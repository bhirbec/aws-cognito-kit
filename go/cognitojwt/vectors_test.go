package cognitojwt_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/bhirbec/aws-cognito-kit/go/cognitojwt"
)

// The Python package builds a list of tokens with the verdict both verifiers must reach
// (python/tests/vectors.py) and checks it itself. scripts/cross-check hands the same file to
// this test, which is skipped when nobody did.
func TestSharedVerdicts(t *testing.T) {
	path := os.Getenv("COGNITO_KIT_VECTORS")
	if path == "" {
		t.Skip("COGNITO_KIT_VECTORS is not set: run scripts/cross-check")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Now        int64           `json:"now"`
		Region     string          `json:"region"`
		UserPoolID string          `json:"user_pool_id"`
		ClientID   string          `json:"client_id"`
		JWKS       json.RawMessage `json:"jwks"`
		Cases      []struct {
			Name     string `json:"name"`
			TokenUse string `json:"token_use"`
			Token    string `json:"token"`
			Expect   string `json:"expect"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Cases) < 40 {
		t.Fatalf("only %d cases: is this the right file?", len(vectors.Cases))
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(vectors.JWKS) }))
	t.Cleanup(server.Close)

	for _, c := range vectors.Cases {
		t.Run(c.Name, func(t *testing.T) {
			verifier, err := cognitojwt.NewVerifier(cognitojwt.Config{
				Region:     vectors.Region,
				UserPoolID: vectors.UserPoolID,
				ClientIDs:  []string{vectors.ClientID},
				TokenUse:   cognitojwt.TokenUse(c.TokenUse),
				JWKSURL:    server.URL,
				Now:        func() time.Time { return time.Unix(vectors.Now, 0) },
			})
			if err != nil {
				t.Fatal(err)
			}
			verdict := "ok"
			if _, err := verifier.Verify(context.Background(), c.Token); err != nil {
				var refused *cognitojwt.Error
				if !errors.As(err, &refused) || refused.Status != http.StatusUnauthorized {
					t.Fatalf("not a 401 refusal: %v", err)
				}
				verdict = refused.Code
			}
			if verdict != c.Expect {
				t.Fatalf("Go says %s, the shared verdict is %s", verdict, c.Expect)
			}
		})
	}
}
