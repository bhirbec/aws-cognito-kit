// Package cognitotest is a user pool for tests: a local RSA key, a server publishing the key
// set a pool would, and tokens signed with it. Nothing here talks to AWS, and no token it makes
// is accepted by a real pool.
package cognitotest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"time"

	"github.com/bhirbec/aws-cognito-kit/go/cognitojwt"
)

// Pool signs tokens and serves its key set over HTTP. Close it when the test ends.
type Pool struct {
	Region     string
	UserPoolID string
	ClientID   string
	Issuer     string
	// URL is where the key set is served: use it as Config.JWKSURL.
	URL string
	// Kid is the id of the key that signs new tokens.
	Kid string

	server  *httptest.Server
	mu      sync.Mutex
	keys    map[string]*rsa.PrivateKey
	order   []string
	made    int
	fetches atomic.Int64
	offline atomic.Bool
}

// NewPool starts a pool with one 2048-bit signing key.
func NewPool() *Pool {
	p := &Pool{
		Region:     "us-east-1",
		UserPoolID: "us-east-1_EXAMPLE",
		ClientID:   "exampleclientid",
		keys:       map[string]*rsa.PrivateKey{},
	}
	p.Issuer = fmt.Sprintf("https://cognito-idp.%s.amazonaws.com/%s", p.Region, p.UserPoolID)
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.fetches.Add(1)
		if p.offline.Load() {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(p.JWKS())
	}))
	p.URL = p.server.URL + "/.well-known/jwks.json"
	p.Rotate(true, 2048)
	return p
}

// Close stops the key-set server.
func (p *Pool) Close() { p.server.Close() }

// Fetches is how many times the key set was requested.
func (p *Pool) Fetches() int { return int(p.fetches.Load()) }

// SetOffline makes the key-set server fail, as an outage would.
func (p *Pool) SetOffline(offline bool) { p.offline.Store(offline) }

// Rotate starts signing with a new key, as Cognito does, and returns its key id. With
// keepPrevious false the earlier keys are no longer published.
func (p *Pool) Rotate(keepPrevious bool, bits int) string {
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		panic(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !keepPrevious {
		p.keys, p.order = map[string]*rsa.PrivateKey{}, nil
	}
	p.made++
	p.Kid = fmt.Sprintf("test-key-%d-%d", p.made, bits)
	p.keys[p.Kid] = key
	p.order = append(p.order, p.Kid)
	return p.Kid
}

// JWKS is the key set document the pool publishes.
func (p *Pool) JWKS() map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	keys := []map[string]string{}
	for _, kid := range p.order {
		public := p.keys[kid].PublicKey
		keys = append(keys, map[string]string{
			"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid,
			"n": base64.RawURLEncoding.EncodeToString(public.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(public.E)).Bytes()),
		})
	}
	return map[string]any{"keys": keys}
}

// Config is a verifier config for this pool.
func (p *Pool) Config(use cognitojwt.TokenUse) cognitojwt.Config {
	return cognitojwt.Config{
		Region:     p.Region,
		UserPoolID: p.UserPoolID,
		ClientIDs:  []string{p.ClientID},
		TokenUse:   use,
		JWKSURL:    p.URL,
	}
}

// Claims is the claims Cognito puts in an ID or an access token issued at now.
func (p *Pool) Claims(use cognitojwt.TokenUse, sub string, now time.Time) map[string]any {
	issued := now.Unix()
	claims := map[string]any{
		"sub": sub, "iss": p.Issuer, "token_use": string(use),
		"iat": issued, "auth_time": issued, "exp": issued + 3600,
		"jti": "jti-" + sub + "-" + string(use),
	}
	if use == cognitojwt.TokenUseID {
		claims["aud"] = p.ClientID
		claims["cognito:username"] = sub
		claims["email"] = sub + "@example.com"
		claims["email_verified"] = true
	} else {
		claims["client_id"] = p.ClientID
		claims["username"] = sub
		claims["scope"] = "aws.cognito.signin.user.admin"
	}
	return claims
}

// Token is a signed token for sub issued at now. Each override replaces a claim; a nil value
// removes it.
func (p *Pool) Token(use cognitojwt.TokenUse, sub string, now time.Time, overrides map[string]any) string {
	claims := p.Claims(use, sub, now)
	for name, value := range overrides {
		if value == nil {
			delete(claims, name)
		} else {
			claims[name] = value
		}
	}
	return p.Sign(claims, p.Kid)
}

// Sign signs claims with the key published as kid, or with the current key under a kid the
// pool never published.
func (p *Pool) Sign(claims map[string]any, kid string) string {
	p.mu.Lock()
	key, ok := p.keys[kid]
	if !ok {
		key = p.keys[p.Kid]
	}
	p.mu.Unlock()
	return SignWith(key, map[string]any{"alg": "RS256", "typ": "JWT", "kid": kid}, claims)
}

// SignWith is an RS256 token with this header and these claims, signed by key. For forging
// tokens a verifier must refuse.
func SignWith(key *rsa.PrivateKey, header, claims map[string]any) string {
	input := Encode(header) + "." + Encode(claims)
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

// Encode is one segment of a JWT: value as JSON, base64url without padding.
func Encode(value any) string {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}
