package service

import (
	"fmt"
	"time"
)

// Error is an API error with a stable code (section 6.7). The HTTP layer
// renders it as application/problem+json.
type Error struct {
	Status int
	Code   string
	Title  string
	Extra  map[string]any // e.g. integration, authorize_url

	// RetryAfter is the wait a 429 asks for (the Retry-After header).
	RetryAfter time.Duration
}

func (e *Error) Error() string { return fmt.Sprintf("%d %s", e.Status, e.Code) }

var catalogue = map[string]struct {
	status int
	title  string
}{
	"invalid_service_token":     {401, "Invalid service token"},
	"invalid_user_token":        {401, "Invalid user token"},
	"caller_not_allowed":        {403, "Caller not allowed"},
	"owner_mismatch":            {403, "Owner mismatch"},
	"owner_suspended":           {403, "Owner suspended"},
	"delegation_required":       {403, "Delegation required"},
	"delegation_not_allowed":    {403, "Delegation not allowed"},
	"impersonation_not_allowed": {403, "Impersonation not allowed"},
	"return_url_not_allowed":    {403, "Return URL not allowed"},
	"connection_not_found":      {404, "Connection not found"},
	"connection_required":       {409, "Connection required"},
	"reauth_required":           {409, "Re-authorization required"},
	"insufficient_scope":        {409, "Insufficient scope"},
	"external_account_mismatch": {409, "External account mismatch"},
	"cursor_expired":            {410, "Cursor expired"},
	"invalid_completion":        {422, "Invalid completion"},
	"invalid_request":           {422, "Invalid request"},
	"rate_limited":              {429, "Rate limited"},
	"provider_error":            {502, "Provider error"},
	"provider_unavailable":      {503, "Provider unavailable"},
	"release_paused":            {503, "Release paused"},
	// The connection or consent names an OAuth client that is not in the
	// configuration (renamed or removed): an operator must act.
	"oauth_client_not_configured": {503, "OAuth client not configured"},
}

// Err returns the error for a code of the catalogue.
func Err(code string) *Error {
	c, ok := catalogue[code]
	if !ok {
		panic("service: unknown error code " + code)
	}
	return &Error{Status: c.status, Code: code, Title: c.title}
}

// With adds a field to the problem document.
func (e *Error) With(k string, v any) *Error {
	if e.Extra == nil {
		e.Extra = map[string]any{}
	}
	e.Extra[k] = v
	return e
}

// clone returns a copy that can be changed without changing e: an error a
// shared refresh returns reaches every waiter.
func (e *Error) clone() *Error {
	c := *e
	if e.Extra != nil {
		c.Extra = make(map[string]any, len(e.Extra))
		for k, v := range e.Extra {
			c.Extra[k] = v
		}
	}
	return &c
}

// Invalid is invalid_request with a detail.
func Invalid(detail string) *Error {
	return Err("invalid_request").With("detail", detail)
}
