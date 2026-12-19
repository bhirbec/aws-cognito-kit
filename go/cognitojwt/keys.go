package cognitojwt

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	// A key set is fetched again for an unknown key id at most this often, so a stream of
	// tokens with made-up key ids cannot turn each request into a call to Cognito.
	refetchCooldown = time.Minute
	// Keys are re-read this often so one Cognito has retired stops being trusted.
	maxKeyAge  = time.Hour
	minRSABits = 2048
)

// keySet is the pool's signing keys by key id: fetched on first use, again for a key id not
// seen yet (Cognito rotated) and when they have aged, and kept through a failed fetch.
type keySet struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu          sync.Mutex
	keys        map[string]*rsa.PublicKey
	fetchedAt   time.Time
	attemptedAt time.Time
	failed      bool
}

func (s *keySet) key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	aged := s.fetchedAt.IsZero() || now.Sub(s.fetchedAt) >= maxKeyAge
	cooling := !s.attemptedAt.IsZero() && now.Sub(s.attemptedAt) < refetchCooldown
	if _, known := s.keys[kid]; (!known || aged) && !cooling {
		s.attemptedAt = now
		if keys, err := s.fetch(ctx); err != nil {
			s.failed = true
		} else {
			s.keys, s.fetchedAt, s.failed = keys, now, false
		}
	}

	if key, ok := s.keys[kid]; ok {
		return key, nil
	}
	if s.failed {
		return nil, errUnavailable
	}
	return nil, refuse(CodeUnknownKey, "The token is not signed by a key of this user pool.")
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (s *keySet) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return nil, err
	}
	response, err := s.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: HTTP %d", response.StatusCode)
	}
	var document struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&document); err != nil {
		return nil, err
	}

	keys := make(map[string]*rsa.PublicKey)
	for _, k := range document.Keys {
		if key := k.publicKey(); key != nil {
			keys[k.Kid] = key
		}
	}
	// A reply with no usable key is a broken reply (a captive portal, an outage page), not a
	// pool that stopped signing: the keys already held are worth more than it.
	if len(keys) == 0 {
		return nil, errors.New("jwks: no usable signing key")
	}
	return keys, nil
}

// publicKey is the RSA key of a JWK that is a strong RS256 signing key, or nil.
func (k jwk) publicKey() *rsa.PublicKey {
	if k.Kid == "" || k.Kty != "RSA" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
		return nil
	}
	n, errN := base64.RawURLEncoding.DecodeString(k.N)
	e, errE := base64.RawURLEncoding.DecodeString(k.E)
	if errN != nil || errE != nil || len(e) == 0 || len(e) > 4 {
		return nil
	}
	modulus := new(big.Int).SetBytes(n)
	exponent := int(new(big.Int).SetBytes(e).Int64())
	if modulus.BitLen() < minRSABits || exponent < 3 || exponent%2 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: modulus, E: exponent}
}
