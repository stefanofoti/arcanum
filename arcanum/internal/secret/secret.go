// Package secret holds token types that never print their value (decision 34).
//
// String, GoString, MarshalJSON, MarshalText and LogValue all return
// "[redacted]". The value is read only through Reveal, which is used by the
// provider adapter and by the POST /tokens response.
package secret

import (
	"encoding/json"
	"log/slog"
)

const redacted = "[redacted]"

// RefreshToken is a provider refresh token. It never leaves Arcanum (NFR5).
type RefreshToken struct{ v string }

// AccessToken is a provider access token.
type AccessToken struct{ v string }

// NewRefreshToken wraps a value.
func NewRefreshToken(v string) RefreshToken { return RefreshToken{v} }

// NewAccessToken wraps a value.
func NewAccessToken(v string) AccessToken { return AccessToken{v} }

// Reveal returns the value. Callers: provider adapter, crypto layer.
func (t RefreshToken) Reveal() string { return t.v }

// Reveal returns the value. Callers: provider adapter, crypto layer, POST /tokens.
func (t AccessToken) Reveal() string { return t.v }

// IsZero reports whether the token is empty.
func (t RefreshToken) IsZero() bool { return t.v == "" }

// IsZero reports whether the token is empty.
func (t AccessToken) IsZero() bool { return t.v == "" }

func (RefreshToken) String() string               { return redacted }
func (RefreshToken) GoString() string             { return redacted }
func (RefreshToken) MarshalJSON() ([]byte, error) { return json.Marshal(redacted) }
func (RefreshToken) MarshalText() ([]byte, error) { return []byte(redacted), nil }
func (RefreshToken) LogValue() slog.Value         { return slog.StringValue(redacted) }
func (AccessToken) String() string                { return redacted }
func (AccessToken) GoString() string              { return redacted }
func (AccessToken) MarshalJSON() ([]byte, error)  { return json.Marshal(redacted) }
func (AccessToken) MarshalText() ([]byte, error)  { return []byte(redacted), nil }
func (AccessToken) LogValue() slog.Value          { return slog.StringValue(redacted) }
