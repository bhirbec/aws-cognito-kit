package cognitojwt_test

// The verifier against a local pool: tokens signed with a local RSA key, the key set served by
// an httptest server. No AWS, and not evidence about a real pool's tokens.

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bhirbec/aws-cognito-kit/go/cognitojwt"
	"github.com/bhirbec/aws-cognito-kit/go/cognitojwt/cognitotest"
)

var epoch = time.Unix(1_800_000_000, 0)

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type world struct {
	pool  *cognitotest.Pool
	clock *clock
}

func newWorld(t *testing.T) *world {
	t.Helper()
	pool := cognitotest.NewPool()
	t.Cleanup(pool.Close)
	return &world{pool: pool, clock: &clock{now: epoch}}
}

func (w *world) verifier(t *testing.T, use cognitojwt.TokenUse, edit ...func(*cognitojwt.Config)) *cognitojwt.Verifier {
	t.Helper()
	config := w.pool.Config(use)
	config.Now = w.clock.Now
	for _, e := range edit {
		e(&config)
	}
	verifier, err := cognitojwt.NewVerifier(config)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return verifier
}

func (w *world) token(use cognitojwt.TokenUse, overrides map[string]any) string {
	return w.pool.Token(use, "user-1", epoch, overrides)
}

func wantRefused(t *testing.T, v *cognitojwt.Verifier, token string, status int, code string) {
	t.Helper()
	claims, err := v.Verify(context.Background(), token)
	var refused *cognitojwt.Error
	if !errors.As(err, &refused) {
		t.Fatalf("want %d %s, got claims %+v and error %v", status, code, claims, err)
	}
	if refused.Status != status || refused.Code != code {
		t.Fatalf("want %d %s, got %d %s (%s)", status, code, refused.Status, refused.Code, refused.Message)
	}
}

func wantAccepted(t *testing.T, v *cognitojwt.Verifier, token string) *cognitojwt.Claims {
	t.Helper()
	claims, err := v.Verify(context.Background(), token)
	if err != nil {
		t.Fatalf("want accepted, got %v", err)
	}
	return claims
}

// ---- what is accepted ----

func TestIDTokenIsVerifiedAndItsClaimsReturned(t *testing.T) {
	w := newWorld(t)
	token := w.pool.Token(cognitojwt.TokenUseID, "ada", epoch, map[string]any{"cognito:groups": []string{"admins", "beta"}})
	claims := wantAccepted(t, w.verifier(t, cognitojwt.TokenUseID), token)
	if claims.Subject != "ada" || claims.TokenUse != cognitojwt.TokenUseID || claims.ClientID != "exampleclientid" {
		t.Fatalf("identity: %+v", claims)
	}
	if claims.Username != "ada" || claims.Email != "ada@example.com" || !claims.EmailVerified {
		t.Fatalf("profile: %+v", claims)
	}
	if strings.Join(claims.Groups, ",") != "admins,beta" || claims.Raw["iss"] != w.pool.Issuer {
		t.Fatalf("groups and raw: %+v", claims)
	}
}

func TestAccessTokenIsVerifiedAgainstClientIDNotAud(t *testing.T) {
	w := newWorld(t)
	token := w.pool.Token(cognitojwt.TokenUseAccess, "ada", epoch, nil)
	claims := wantAccepted(t, w.verifier(t, cognitojwt.TokenUseAccess), token)
	if _, hasAud := claims.Raw["aud"]; hasAud {
		t.Fatal("an access token carries no aud")
	}
	if claims.Subject != "ada" || claims.TokenUse != cognitojwt.TokenUseAccess || claims.ClientID != "exampleclientid" || claims.Username != "ada" {
		t.Fatalf("identity: %+v", claims)
	}
	if strings.Join(claims.Scopes, ",") != "aws.cognito.signin.user.admin" || claims.Email != "" {
		t.Fatalf("scopes: %+v", claims)
	}
}

func TestAnyOfTheConfiguredAppClientsIsAccepted(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID, func(c *cognitojwt.Config) { c.ClientIDs = []string{"web-client", "mobile-client"} })
	if got := wantAccepted(t, v, w.token(cognitojwt.TokenUseID, map[string]any{"aud": "mobile-client"})).ClientID; got != "mobile-client" {
		t.Fatalf("client: %s", got)
	}
	wantRefused(t, v, w.token(cognitojwt.TokenUseID, nil), 401, cognitojwt.CodeInvalidAudience)
}

// ---- what is refused, and why ----

func TestTheOtherTokenOfTheSameUserIsRefused(t *testing.T) {
	w := newWorld(t)
	id, access := w.verifier(t, cognitojwt.TokenUseID), w.verifier(t, cognitojwt.TokenUseAccess)
	wantRefused(t, id, w.token(cognitojwt.TokenUseAccess, nil), 401, cognitojwt.CodeInvalidTokenUse)
	wantRefused(t, access, w.token(cognitojwt.TokenUseID, nil), 401, cognitojwt.CodeInvalidTokenUse)
	wantRefused(t, id, w.token(cognitojwt.TokenUseID, map[string]any{"token_use": nil}), 401, cognitojwt.CodeInvalidTokenUse)
	wantRefused(t, id, w.token(cognitojwt.TokenUseID, map[string]any{"token_use": "refresh"}), 401, cognitojwt.CodeInvalidTokenUse)
}

func TestATokenForAnotherAppClientOfTheSamePoolIsRefused(t *testing.T) {
	w := newWorld(t)
	id, access := w.verifier(t, cognitojwt.TokenUseID), w.verifier(t, cognitojwt.TokenUseAccess)
	wantRefused(t, id, w.token(cognitojwt.TokenUseID, map[string]any{"aud": "another-client"}), 401, cognitojwt.CodeInvalidAudience)
	wantRefused(t, access, w.token(cognitojwt.TokenUseAccess, map[string]any{"client_id": "another-client"}), 401, cognitojwt.CodeInvalidAudience)
	// An access token is judged by client_id alone: a matching aud does not rescue it, and vice versa.
	wantRefused(t, access, w.token(cognitojwt.TokenUseAccess, map[string]any{"client_id": nil, "aud": "exampleclientid"}), 401, cognitojwt.CodeInvalidAudience)
	wantRefused(t, id, w.token(cognitojwt.TokenUseID, map[string]any{"aud": nil, "client_id": "exampleclientid"}), 401, cognitojwt.CodeInvalidAudience)
	wantRefused(t, id, w.token(cognitojwt.TokenUseID, map[string]any{"aud": []string{"exampleclientid"}}), 401, cognitojwt.CodeInvalidAudience)
}

func TestATokenOfAnotherPoolOrIssuerIsRefused(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	for _, issuer := range []any{
		"https://cognito-idp.us-east-1.amazonaws.com/us-east-1_OTHER",
		"https://cognito-idp.eu-west-1.amazonaws.com/us-east-1_EXAMPLE",
		"https://evil.example.com/us-east-1_EXAMPLE",
		w.pool.Issuer + "/",
		nil,
	} {
		wantRefused(t, v, w.token(cognitojwt.TokenUseID, map[string]any{"iss": issuer}), 401, cognitojwt.CodeInvalidIssuer)
	}
}

func TestExpiryIsJudgedOnTheServersClockWithTheConfiguredLeeway(t *testing.T) {
	w := newWorld(t)
	token := w.token(cognitojwt.TokenUseID, nil) // expires an hour after epoch
	strict := w.verifier(t, cognitojwt.TokenUseID)
	lenient := w.verifier(t, cognitojwt.TokenUseID, func(c *cognitojwt.Config) { c.Leeway = 30 * time.Second })

	w.clock.Advance(time.Hour)
	wantAccepted(t, strict, token) // at the very second of expiry
	w.clock.Advance(time.Second)
	wantRefused(t, strict, token, 401, cognitojwt.CodeTokenExpired)
	wantAccepted(t, lenient, token)
	w.clock.Advance(30 * time.Second)
	wantRefused(t, lenient, token, 401, cognitojwt.CodeTokenExpired)
}

func TestMissingOrNonsenseClaimsAreRefused(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	wantRefused(t, v, w.token(cognitojwt.TokenUseID, map[string]any{"exp": nil}), 401, cognitojwt.CodeMissingClaim)
	wantRefused(t, v, w.token(cognitojwt.TokenUseID, map[string]any{"exp": "tomorrow"}), 401, cognitojwt.CodeMissingClaim)
	wantRefused(t, v, w.token(cognitojwt.TokenUseID, map[string]any{"sub": nil}), 401, cognitojwt.CodeMissingClaim)
	wantRefused(t, v, w.token(cognitojwt.TokenUseID, map[string]any{"nbf": epoch.Unix() + 600}), 401, cognitojwt.CodeTokenNotYetValid)
	wantAccepted(t, v, w.token(cognitojwt.TokenUseID, map[string]any{"nbf": epoch.Unix() - 1}))
}

func TestATamperedOrForeignTokenIsRefused(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	parts := strings.Split(w.token(cognitojwt.TokenUseID, nil), ".")
	forged := strings.Split(w.pool.Token(cognitojwt.TokenUseID, "admin", epoch, nil), ".")[1]
	wantRefused(t, v, parts[0]+"."+forged+"."+parts[2], 401, cognitojwt.CodeInvalidSignature)
	wantRefused(t, v, parts[0]+"."+parts[1]+"."+parts[2][:len(parts[2])-4]+"AAAA", 401, cognitojwt.CodeInvalidSignature)

	// Signed by someone else's key, claiming this pool's key id.
	stranger, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signed := cognitotest.SignWith(stranger, map[string]any{"alg": "RS256", "kid": w.pool.Kid}, w.pool.Claims(cognitojwt.TokenUseID, "user-1", epoch))
	wantRefused(t, v, signed, 401, cognitojwt.CodeInvalidSignature)
}

func TestOnlyRS256IsAccepted(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	claims := cognitotest.Encode(w.pool.Claims(cognitojwt.TokenUseID, "user-1", epoch))

	none := cognitotest.Encode(map[string]any{"alg": "none", "kid": w.pool.Kid}) + "." + claims + "."
	wantRefused(t, v, none, 401, cognitojwt.CodeUnsupportedAlgorithm)

	// The classic confusion: an HMAC token keyed with the public key's text.
	input := cognitotest.Encode(map[string]any{"alg": "HS256", "kid": w.pool.Kid}) + "." + claims
	mac := hmac.New(sha256.New, []byte("the-public-key-as-a-shared-secret"))
	mac.Write([]byte(input))
	wantRefused(t, v, input+"."+base64.RawURLEncoding.EncodeToString(mac.Sum(nil)), 401, cognitojwt.CodeUnsupportedAlgorithm)

	if w.pool.Fetches() != 0 {
		t.Fatalf("refused before any key was needed, yet %d fetches", w.pool.Fetches())
	}
}

func TestMalformedTokensAreRefused(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	for _, token := range []string{"", "abc", "a.b", "a.b.c", "....", "eyJhbGciOiJSUzI1NiJ9.e30.sig"} {
		wantRefused(t, v, token, 401, cognitojwt.CodeMalformedToken)
	}
	// A header that is JSON but names no key.
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256"}`))
	wantRefused(t, v, header+".e30.c2ln", 401, cognitojwt.CodeMalformedToken)
}

// ---- the pool's keys ----

func TestKeysAreFetchedOnceAndCached(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	for i := 0; i < 5; i++ {
		wantAccepted(t, v, w.token(cognitojwt.TokenUseID, nil))
	}
	if w.pool.Fetches() != 1 {
		t.Fatalf("fetches: %d", w.pool.Fetches())
	}
}

func TestRotationANewKeyIDTriggersOneRefetch(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	old := w.token(cognitojwt.TokenUseID, nil)
	wantAccepted(t, v, old)
	w.clock.Advance(time.Minute)

	w.pool.Rotate(true, 2048)
	wantAccepted(t, v, w.token(cognitojwt.TokenUseID, nil))
	wantAccepted(t, v, old) // the previous key is still published
	if w.pool.Fetches() != 2 {
		t.Fatalf("fetches: %d", w.pool.Fetches())
	}
}

func TestARetiredKeyStopsBeingTrustedOnceTheKeysAge(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	old := w.pool.Token(cognitojwt.TokenUseID, "user-1", epoch.Add(time.Hour), nil)
	wantAccepted(t, v, old)
	w.pool.Rotate(false, 2048)
	wantAccepted(t, v, old) // still cached
	w.clock.Advance(time.Hour)
	wantRefused(t, v, old, 401, cognitojwt.CodeUnknownKey)
}

func TestUnknownKeyIDsCannotMakeEveryRequestCallCognito(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	wantAccepted(t, v, w.token(cognitojwt.TokenUseID, nil))
	bogus := w.pool.Sign(w.pool.Claims(cognitojwt.TokenUseID, "user-1", epoch), "made-up")
	for i := 0; i < 20; i++ {
		wantRefused(t, v, bogus, 401, cognitojwt.CodeUnknownKey)
	}
	if w.pool.Fetches() != 1 {
		t.Fatalf("fetches: %d", w.pool.Fetches())
	}
	w.clock.Advance(time.Minute)
	wantRefused(t, v, bogus, 401, cognitojwt.CodeUnknownKey)
	if w.pool.Fetches() != 2 {
		t.Fatalf("fetches after the cooldown: %d", w.pool.Fetches())
	}
}

func TestNetworkDownWithNoKeysIsUnavailableNotUnauthorized(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	w.pool.SetOffline(true)
	token := w.token(cognitojwt.TokenUseID, nil)
	wantRefused(t, v, token, 503, cognitojwt.CodeAuthUnavailable)
	wantRefused(t, v, token, 503, cognitojwt.CodeAuthUnavailable)
	if w.pool.Fetches() != 1 {
		t.Fatalf("not retried on every request, yet %d fetches", w.pool.Fetches())
	}
	w.pool.SetOffline(false)
	w.clock.Advance(time.Minute)
	wantAccepted(t, v, token)
}

func TestNetworkDownKeepsServingTheKeysAlreadyHeld(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	token := w.pool.Token(cognitojwt.TokenUseID, "user-1", epoch.Add(2*time.Hour), nil)
	wantAccepted(t, v, token)
	w.pool.SetOffline(true)
	w.clock.Advance(time.Hour + time.Second)
	wantAccepted(t, v, token) // stale keys beat an outage
	// A key that cannot be checked during the outage is "cannot tell", not "forged".
	wantRefused(t, v, w.pool.Sign(w.pool.Claims(cognitojwt.TokenUseID, "user-1", epoch), "rotated-while-down"), 503, cognitojwt.CodeAuthUnavailable)
}

func TestAnUnreachableKeyServerIsUnavailable(t *testing.T) {
	w := newWorld(t)
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	v := w.verifier(t, cognitojwt.TokenUseID, func(c *cognitojwt.Config) { c.JWKSURL = dead.URL })
	wantRefused(t, v, w.token(cognitojwt.TokenUseID, nil), 503, cognitojwt.CodeAuthUnavailable)
}

func TestABrokenKeyDocumentDoesNotReplaceGoodKeys(t *testing.T) {
	w := newWorld(t)
	replies := []string{"", `{}`, `{"keys":[{"kty":"RSA","kid":"x","n":"AQAB","e":"AQAB"}]}`, `<html>`}
	served := 0
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		reply := replies[min(served, len(replies)-1)]
		if served == 0 {
			_ = json.NewEncoder(rw).Encode(w.pool.JWKS())
		} else {
			_, _ = rw.Write([]byte(reply))
		}
		served++
	}))
	t.Cleanup(server.Close)
	v := w.verifier(t, cognitojwt.TokenUseID, func(c *cognitojwt.Config) { c.JWKSURL = server.URL })
	token := w.pool.Token(cognitojwt.TokenUseID, "user-1", epoch.Add(10*time.Hour), nil)
	wantAccepted(t, v, token)
	for i := 0; i < 3; i++ {
		w.clock.Advance(time.Hour)
		wantAccepted(t, v, token)
	}
	if served != 4 {
		t.Fatalf("each aged check asked once: %d", served)
	}
}

func TestKeysThatAreNotStrongRS256SigningKeysAreIgnored(t *testing.T) {
	w := newWorld(t)
	weak := cognitotest.NewPool()
	t.Cleanup(weak.Close)
	weak.Rotate(false, 1024)

	document := w.pool.JWKS()
	good := document["keys"].([]map[string]string)[0]
	keys := append([]map[string]string{good}, weak.JWKS()["keys"].([]map[string]string)...)
	enc := map[string]string{}
	other := map[string]string{}
	for k, val := range good {
		enc[k], other[k] = val, val
	}
	enc["kid"], enc["use"] = "enc-key", "enc"
	other["kid"], other["alg"] = "other-alg", "RS512"
	keys = append(keys, enc, other)
	server := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"keys": keys})
	}))
	t.Cleanup(server.Close)

	v := w.verifier(t, cognitojwt.TokenUseID, func(c *cognitojwt.Config) { c.JWKSURL = server.URL })
	wantAccepted(t, v, w.token(cognitojwt.TokenUseID, nil))
	wantRefused(t, v, weak.Token(cognitojwt.TokenUseID, "user-1", epoch, nil), 401, cognitojwt.CodeUnknownKey)
	for _, kid := range []string{"enc-key", "other-alg"} {
		wantRefused(t, v, w.pool.Sign(w.pool.Claims(cognitojwt.TokenUseID, "user-1", epoch), kid), 401, cognitojwt.CodeUnknownKey)
	}
}

func TestConcurrentFirstRequestsShareOneFetch(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	token := w.token(cognitojwt.TokenUseID, nil)
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := v.Verify(context.Background(), token)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if w.pool.Fetches() != 1 {
		t.Fatalf("fetches: %d", w.pool.Fetches())
	}
}

func TestTheKeysAreReadFromThePoolsOwnAddress(t *testing.T) {
	var asked string
	transport := roundTripper(func(r *http.Request) (*http.Response, error) {
		asked = r.URL.String()
		return nil, errors.New("no network in tests")
	})
	v, err := cognitojwt.NewVerifier(cognitojwt.Config{
		Region: "us-east-1", UserPoolID: "us-east-1_EXAMPLE", ClientIDs: []string{"c"}, TokenUse: cognitojwt.TokenUseID,
		HTTPClient: &http.Client{Transport: transport},
	})
	if err != nil {
		t.Fatal(err)
	}
	pool := cognitotest.NewPool()
	t.Cleanup(pool.Close)
	_, _ = v.Verify(context.Background(), pool.Token(cognitojwt.TokenUseID, "user-1", time.Now(), nil))
	if asked != "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json" {
		t.Fatalf("asked %q", asked)
	}
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// ---- the header, the config and the middleware ----

func TestBearerToken(t *testing.T) {
	for _, header := range []string{"Bearer abc.def.ghi", "bearer abc.def.ghi", "BEARER   abc.def.ghi  "} {
		if token, err := cognitojwt.BearerToken(header); err != nil || token != "abc.def.ghi" {
			t.Fatalf("%q: %q %v", header, token, err)
		}
	}
	for _, header := range []string{"", "Bearer", "Bearer ", "abc.def.ghi", "Basic abc", "Bearer a b", "Token abc"} {
		_, err := cognitojwt.BearerToken(header)
		var refused *cognitojwt.Error
		if !errors.As(err, &refused) || refused.Status != 401 || refused.Code != cognitojwt.CodeMissingToken {
			t.Fatalf("%q: %v", header, err)
		}
	}
}

func TestAConfigThatWouldAcceptTooMuchNeverStarts(t *testing.T) {
	valid := cognitojwt.Config{Region: "us-east-1", UserPoolID: "us-east-1_EXAMPLE", ClientIDs: []string{"c"}, TokenUse: cognitojwt.TokenUseID}
	if _, err := cognitojwt.NewVerifier(valid); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*cognitojwt.Config){
		"at least one app client":      func(c *cognitojwt.Config) { c.ClientIDs = nil },
		"must name at least one":       func(c *cognitojwt.Config) { c.ClientIDs = []string{""} },
		"TokenUse must be":             func(c *cognitojwt.Config) { c.TokenUse = "both" },
		"TokenUseID or TokenUseAccess": func(c *cognitojwt.Config) { c.TokenUse = "" },
		"are required":                 func(c *cognitojwt.Config) { c.UserPoolID = "" },
		"UserPoolID (such as":          func(c *cognitojwt.Config) { c.UserPoolID = "EXAMPLE" },
		"is not a pool of region":      func(c *cognitojwt.Config) { c.Region = "eu-west-1" },
		"Region and UserPoolID":        func(c *cognitojwt.Config) { c.Region = "" },
		"Leeway must be zero to five":  func(c *cognitojwt.Config) { c.Leeway = 6 * time.Minute },
		"Leeway must be zero":          func(c *cognitojwt.Config) { c.Leeway = -time.Second },
	}
	for want, edit := range cases {
		config := valid
		edit(&config)
		if _, err := cognitojwt.NewVerifier(config); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want an error containing %q, got %v", want, err)
		}
	}
}

func TestMiddleware(t *testing.T) {
	w := newWorld(t)
	v := w.verifier(t, cognitojwt.TokenUseID)
	handler := v.Middleware(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		claims, ok := cognitojwt.FromContext(r.Context())
		if !ok {
			t.Error("no claims in the request context")
		}
		_, _ = rw.Write([]byte("hello " + claims.Subject))
	}))

	call := func(authorization string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/", nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		recorder := httptest.NewRecorder()
		handler.ServeHTTP(recorder, request)
		return recorder
	}
	body := func(r *httptest.ResponseRecorder) (code string) {
		var decoded struct {
			Error struct{ Code, Message string }
		}
		if err := json.Unmarshal(r.Body.Bytes(), &decoded); err != nil || decoded.Error.Message == "" {
			t.Fatalf("body %q: %v", r.Body.String(), err)
		}
		return decoded.Error.Code
	}

	if ok := call("Bearer " + w.token(cognitojwt.TokenUseID, nil)); ok.Code != 200 || ok.Body.String() != "hello user-1" {
		t.Fatalf("valid token: %d %s", ok.Code, ok.Body.String())
	}

	none := call("")
	if none.Code != 401 || body(none) != "missing_token" || none.Header().Get("WWW-Authenticate") != "Bearer" || none.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("no header: %d %s %v", none.Code, none.Body.String(), none.Header())
	}
	// A bare token, which a prefix-trimming parser would have let through.
	if bare := call(w.token(cognitojwt.TokenUseID, nil)); bare.Code != 401 || body(bare) != "missing_token" {
		t.Fatalf("bare token: %d %s", bare.Code, bare.Body.String())
	}
	if other := call("Bearer " + w.token(cognitojwt.TokenUseAccess, nil)); other.Code != 401 || body(other) != "invalid_token_use" {
		t.Fatalf("access token: %d %s", other.Code, other.Body.String())
	}

	w.clock.Advance(time.Hour)
	w.pool.SetOffline(true)
	down := call("Bearer " + w.pool.Sign(w.pool.Claims(cognitojwt.TokenUseID, "user-1", epoch), "unseen"))
	if down.Code != 503 || body(down) != "auth_unavailable" || down.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("outage: %d %s", down.Code, down.Body.String())
	}

	if _, ok := cognitojwt.FromContext(context.Background()); ok {
		t.Fatal("claims in a context nobody verified")
	}
	if got, ok := cognitojwt.FromContext(cognitojwt.NewContext(context.Background(), &cognitojwt.Claims{Subject: "x"})); !ok || got.Subject != "x" {
		t.Fatal("NewContext round trip")
	}
}
