package cognitojwt

import "net/http"

// Error is a request refused before any protected work. Status is 401, or 503 when the pool's
// keys cannot be fetched. Code is stable and shared with the Python package.
type Error struct {
	Status  int
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Code + ": " + e.Message }

// The codes of every refusal.
const (
	CodeMissingToken         = "missing_token"
	CodeMalformedToken       = "malformed_token"
	CodeUnsupportedAlgorithm = "unsupported_algorithm"
	CodeUnknownKey           = "unknown_key"
	CodeInvalidSignature     = "invalid_signature"
	CodeMissingClaim         = "missing_claim"
	CodeTokenExpired         = "token_expired"
	CodeTokenNotYetValid     = "token_not_yet_valid"
	CodeInvalidIssuer        = "invalid_issuer"
	CodeInvalidTokenUse      = "invalid_token_use"
	CodeInvalidAudience      = "invalid_audience"
	CodeAuthUnavailable      = "auth_unavailable"
)

func refuse(code, message string) *Error {
	return &Error{Status: http.StatusUnauthorized, Code: code, Message: message}
}

var errUnavailable = &Error{
	Status:  http.StatusServiceUnavailable,
	Code:    CodeAuthUnavailable,
	Message: "Cannot fetch the sign-in service's keys. Try again in a minute.",
}
