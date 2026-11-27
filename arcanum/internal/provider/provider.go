// Package provider defines the adapter interface towards OAuth providers and
// the Google adapter (design sections 4.1, 6.7, 10.1).
package provider

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
)

// Adapter is one OAuth client at one provider.
type Adapter interface {
	// AuthorizeURL builds the consent URL. It always forces consent (R7).
	AuthorizeURL(p AuthorizeParams) string
	// ExchangeCode exchanges an authorization code with its PKCE verifier.
	ExchangeCode(ctx context.Context, code, verifier string) (*Tokens, error)
	// Refresh obtains a new access token.
	Refresh(ctx context.Context, rt secret.RefreshToken) (*Tokens, error)
	// Revoke revokes a grant at the provider.
	Revoke(ctx context.Context, rt secret.RefreshToken) error
}

// AuthorizeParams are the per-request values of a consent URL.
type AuthorizeParams struct {
	State         string
	CodeChallenge string // S256
	Scopes        []string
	LoginHint     string
}

// Tokens is a successful token-endpoint answer.
type Tokens struct {
	AccessToken  secret.AccessToken
	RefreshToken secret.RefreshToken // zero when the provider did not issue a new one
	ExpiresAt    time.Time
	Scopes       []string // granted scopes, read from the response (section 10.1)
	Account      *Account // from the ID token; nil on refresh when absent
}

// Account is the external account the consent was given with.
type Account struct {
	Sub   string
	Email string
}

// Error kinds, mapped as in the table of section 6.7.
type Kind int

const (
	// KindReauth: invalid_grant, interaction_required, admin_policy_enforced.
	// The connection moves to needs_reauth at once (R11).
	KindReauth Kind = iota + 1
	// KindClient: invalid_client, unauthorized_client and other configuration
	// errors. The connection does not change state.
	KindClient
	// KindUnavailable: 5xx, timeout, 429. Retry with backoff.
	KindUnavailable
)

// Error is a classified provider failure.
type Error struct {
	Kind   Kind
	Code   string // provider error code, e.g. invalid_grant
	Reason string // reason recorded on the connection, e.g. invalid_grant, admin_policy
	Status int    // HTTP status from the provider, 0 for transport errors
}

func (e *Error) Error() string {
	return fmt.Sprintf("provider: %s (status %d)", e.Code, e.Status)
}

// AsError returns the classified provider error, if err is one.
func AsError(err error) (*Error, bool) {
	var pe *Error
	ok := errors.As(err, &pe)
	return pe, ok
}

// Classify maps a token-endpoint error code to a kind (section 6.7).
func Classify(status int, code string) *Error {
	switch {
	case code == "invalid_grant" || code == "interaction_required":
		return &Error{Kind: KindReauth, Code: code, Reason: code, Status: status}
	case code == "admin_policy_enforced":
		return &Error{Kind: KindReauth, Code: code, Reason: "admin_policy", Status: status}
	case status == 429 || status >= 500:
		return &Error{Kind: KindUnavailable, Code: code, Status: status}
	default:
		if code == "" {
			code = "unexpected_response"
		}
		return &Error{Kind: KindClient, Code: code, Status: status}
	}
}
