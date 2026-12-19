package cognitojwt

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

type contextKey struct{}

// FromContext is the claims Middleware verified for this request.
func FromContext(ctx context.Context) (*Claims, bool) {
	claims, ok := ctx.Value(contextKey{}).(*Claims)
	return claims, ok
}

// NewContext is ctx carrying claims, as Middleware leaves it. For tests of handlers.
func NewContext(ctx context.Context, claims *Claims) context.Context {
	return context.WithValue(ctx, contextKey{}, claims)
}

// Middleware lets a request through to next only with a valid bearer token, and puts its
// claims in the request context. A refusal is answered with WriteError.
func (v *Verifier) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, err := v.VerifyHeader(r.Context(), r.Header.Get("Authorization"))
		if err != nil {
			WriteError(w, err)
			return
		}
		next.ServeHTTP(w, r.WithContext(NewContext(r.Context(), claims)))
	})
}

// WriteError answers a refused request: the status of the *Error and
// {"error": {"code", "message"}}, the same body the Python package produces.
func WriteError(w http.ResponseWriter, err error) {
	var refused *Error
	if !errors.As(err, &refused) {
		refused = &Error{Status: http.StatusInternalServerError, Code: "internal_error", Message: "The sign-in check failed."}
	}
	if refused.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(refused.Status)
	_ = json.NewEncoder(w).Encode(map[string]map[string]string{
		"error": {"code": refused.Code, "message": refused.Message},
	})
}
