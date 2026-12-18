// Package cognitojwt says who a request is from, by its Amazon Cognito user-pool token.
//
// Verify checks what AWS prescribes for a user-pool JWT: the RS256 signature against the pool's
// published keys, expiry, issuer, token_use, and the app client (aud on an ID token, client_id
// on an access token). Everything it refuses is an *Error with an HTTP status and a stable
// code; the same codes come out of the Python package for the same token.
//
// A local check cannot see revocation: a token stays acceptable until it expires.
package cognitojwt

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

// TokenUse is which of a user's two tokens an API accepts.
type TokenUse string

const (
	TokenUseID     TokenUse = "id"
	TokenUseAccess TokenUse = "access"
)

// Config is the pool and app clients whose tokens an API accepts, and which of the two tokens.
//
// TokenUse has no default on purpose: an API takes ID tokens or access tokens, and accepting
// the other kind by accident is the mistake this check exists to stop.
type Config struct {
	Region     string
	UserPoolID string
	// ClientIDs are the app clients accepted. At least one.
	ClientIDs []string
	TokenUse  TokenUse
	// Leeway is how long after its expiry a token is still accepted. Zero to five minutes.
	Leeway time.Duration

	// JWKSURL is where the pool's keys are read from. Only for tests and proxies: it is
	// derived from the pool.
	JWKSURL string
	// HTTPClient fetches the keys. Default: a client with a five second timeout.
	HTTPClient *http.Client
	// Now is the clock. Default time.Now.
	Now func() time.Time
}

// Issuer is the iss claim of the pool's tokens.
func (c Config) Issuer() string {
	return fmt.Sprintf("https://cognito-idp.%s.amazonaws.com/%s", c.Region, c.UserPoolID)
}

// Claims is a verified token. Subject is the stable user id to key on.
type Claims struct {
	Subject       string
	TokenUse      TokenUse
	ClientID      string
	Username      string
	Email         string
	EmailVerified bool
	Groups        []string
	Scopes        []string
	// Raw is every claim of the token.
	Raw map[string]any
}

// Verifier verifies tokens of one pool. Build one when the service starts and share it: it
// caches the pool's keys and is safe for concurrent use.
type Verifier struct {
	config Config
	issuer string
	keys   *keySet
}

var (
	poolID     = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+)+-\d+_[0-9A-Za-z]+$`)
	tokenShape = regexp.MustCompile(`\A[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*\z`)
)

// NewVerifier checks the config: one that would accept too much never starts.
func NewVerifier(config Config) (*Verifier, error) {
	if config.Region == "" || !poolID.MatchString(config.UserPoolID) {
		return nil, errors.New("cognitojwt: Region and UserPoolID (such as us-east-1_AbCdEfGhI) are required")
	}
	if !strings.HasPrefix(config.UserPoolID, config.Region+"_") {
		return nil, fmt.Errorf("cognitojwt: UserPoolID %s is not a pool of region %s", config.UserPoolID, config.Region)
	}
	if len(config.ClientIDs) == 0 || slices.Contains(config.ClientIDs, "") {
		return nil, errors.New("cognitojwt: ClientIDs must name at least one app client")
	}
	if config.TokenUse != TokenUseID && config.TokenUse != TokenUseAccess {
		return nil, errors.New("cognitojwt: TokenUse must be TokenUseID or TokenUseAccess")
	}
	if config.Leeway < 0 || config.Leeway > 5*time.Minute {
		return nil, errors.New("cognitojwt: Leeway must be zero to five minutes")
	}
	config.ClientIDs = slices.Clone(config.ClientIDs)
	if config.Now == nil {
		config.Now = time.Now
	}
	if config.HTTPClient == nil {
		config.HTTPClient = &http.Client{Timeout: 5 * time.Second}
	}
	if config.JWKSURL == "" {
		config.JWKSURL = config.Issuer() + "/.well-known/jwks.json"
	}
	return &Verifier{
		config: config,
		issuer: config.Issuer(),
		keys:   &keySet{url: config.JWKSURL, client: config.HTTPClient, now: config.Now},
	}, nil
}

// BearerToken is the token of an "Authorization: Bearer <token>" header. Anything else is
// missing_token.
func BearerToken(authorization string) (string, error) {
	scheme, token, _ := strings.Cut(strings.TrimSpace(authorization), " ")
	token = strings.TrimSpace(token)
	if !strings.EqualFold(scheme, "bearer") || token == "" || strings.Contains(token, " ") {
		return "", refuse(CodeMissingToken, "Send Authorization: Bearer with a Cognito token.")
	}
	return token, nil
}

// VerifyHeader is the claims of the bearer token in an Authorization header.
func (v *Verifier) VerifyHeader(ctx context.Context, authorization string) (*Claims, error) {
	token, err := BearerToken(authorization)
	if err != nil {
		return nil, err
	}
	return v.Verify(ctx, token)
}

// Verify is the claims of token, or an *Error saying why it is refused.
//
// Only RS256 exists here, checked with the standard library against RSA keys alone, so the
// algorithm a token names can never choose how it is verified. Nothing in the payload is read
// before the signature is proven, and the claims are then judged in one fixed order, so this
// package and the Python one refuse the same token for the same reason.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	malformed := refuse(CodeMalformedToken, "The bearer token is not a readable JWT.")
	// Go's base64 reader skips line breaks, which would let a token be re-spelled. Three
	// clean base64url parts, or nothing.
	if !tokenShape.MatchString(token) {
		return nil, malformed
	}
	parts := strings.Split(token, ".")
	rawHeader, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || len(rawHeader) == 0 {
		return nil, malformed
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(rawHeader, &header); err != nil {
		return nil, malformed
	}
	if header.Alg != "RS256" {
		return nil, refuse(CodeUnsupportedAlgorithm, "The token is not signed with RS256.")
	}
	if header.Kid == "" {
		return nil, refuse(CodeMalformedToken, "The token names no signing key.")
	}
	payload, errPayload := base64.RawURLEncoding.DecodeString(parts[1])
	signature, errSignature := base64.RawURLEncoding.DecodeString(parts[2])
	if errPayload != nil || errSignature != nil || len(payload) == 0 {
		return nil, malformed
	}

	key, err := v.keys.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], signature) != nil {
		return nil, refuse(CodeInvalidSignature, "The token's signature does not match.")
	}

	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil || claims == nil {
		return nil, malformed
	}
	return v.judge(claims)
}

func (v *Verifier) judge(claims map[string]any) (*Claims, error) {
	now := float64(v.config.Now().Unix())
	leeway := v.config.Leeway.Seconds()

	exp, ok := claims["exp"].(float64)
	if !ok {
		return nil, refuse(CodeMissingClaim, "The token has no expiry.")
	}
	if now > exp+leeway {
		return nil, refuse(CodeTokenExpired, "The token has expired.")
	}
	if nbf, ok := claims["nbf"].(float64); ok && now+leeway < nbf {
		return nil, refuse(CodeTokenNotYetValid, "The token is not valid yet.")
	}
	if iss, _ := claims["iss"].(string); iss != v.issuer {
		return nil, refuse(CodeInvalidIssuer, "The token was not issued by this user pool.")
	}
	use, _ := claims["token_use"].(string)
	if TokenUse(use) != v.config.TokenUse {
		given := "given"
		if use == "id" || use == "access" {
			given = use
		}
		return nil, refuse(CodeInvalidTokenUse, fmt.Sprintf("This API takes the %s token, not the %s one.", v.config.TokenUse, given))
	}
	// An ID token names its app client in aud, an access token in client_id.
	clientClaim := "client_id"
	if v.config.TokenUse == TokenUseID {
		clientClaim = "aud"
	}
	client, _ := claims[clientClaim].(string)
	if client == "" || !slices.Contains(v.config.ClientIDs, client) {
		return nil, refuse(CodeInvalidAudience, "The token was issued to another app client.")
	}
	sub, _ := claims["sub"].(string)
	if sub == "" {
		return nil, refuse(CodeMissingClaim, "The token names no user.")
	}

	username, _ := claims["cognito:username"].(string)
	if username == "" {
		username, _ = claims["username"].(string)
	}
	email, _ := claims["email"].(string)
	verified, _ := claims["email_verified"].(bool)
	scope, _ := claims["scope"].(string)
	var groups []string
	if list, ok := claims["cognito:groups"].([]any); ok {
		for _, g := range list {
			if name, ok := g.(string); ok {
				groups = append(groups, name)
			}
		}
	}
	return &Claims{
		Subject:       sub,
		TokenUse:      v.config.TokenUse,
		ClientID:      client,
		Username:      username,
		Email:         email,
		EmailVerified: verified,
		Groups:        groups,
		Scopes:        strings.Fields(scope),
		Raw:           claims,
	}, nil
}
