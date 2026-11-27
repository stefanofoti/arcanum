package acceptance

import (
	"bytes"
	"context"
	"testing"

	"github.com/stefanofoti/arcanum/arcanum/internal/api"
	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

// The mapping table of section 6.7 at the service: what a provider answer at
// refresh time does to the connection and what the caller gets.
func TestProviderErrorMapping(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)

	kr, _ := crypto.NewKeyring(1, map[int][]byte{1: bytes.Repeat([]byte{0xab}, 32)})
	adapters := map[string]provider.Adapter{}
	failure := &provider.Error{}
	for id, a := range e.adapters {
		adapters[id] = &switchable{Adapter: a, fail: &failure}
	}
	svc := service.New(e.cfg, e.st, kr, adapters, e.log)
	handler := recorded(api.New(svc, auth.NewVerifier(e.cfg, nil), e.log, func(context.Context) error { return nil }).Callers())
	c := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api"), via: handler}

	cases := []struct {
		name       string
		err        *provider.Error
		status     int
		code       string
		connStatus string
		lastError  string // "" : none
		reason     string // event reason, for needs_reauth
	}{
		{"invalid_grant", provider.Classify(400, "invalid_grant"), 409, "reauth_required", "needs_reauth", "invalid_grant", "invalid_grant"},
		{"interaction_required", provider.Classify(400, "interaction_required"), 409, "reauth_required", "needs_reauth", "interaction_required", "interaction_required"},
		{"admin_policy_enforced", provider.Classify(400, "admin_policy_enforced"), 409, "reauth_required", "needs_reauth", "admin_policy", "admin_policy"},
		// A rejected client is a configuration error: never needs_reauth (V14).
		{"invalid_client", provider.Classify(401, "invalid_client"), 502, "provider_error", "active", "invalid_client", ""},
		{"unauthorized_client", provider.Classify(400, "unauthorized_client"), 502, "provider_error", "active", "unauthorized_client", ""},
		{"other 4xx", provider.Classify(403, ""), 502, "provider_error", "active", "unexpected_response", ""},
		{"5xx", provider.Classify(503, ""), 503, "provider_unavailable", "active", "", ""},
		{"429", provider.Classify(429, "rate_limit_exceeded"), 503, "provider_unavailable", "active", "", ""},
		{"timeout", &provider.Error{Kind: provider.KindUnavailable, Code: "timeout"}, 503, "provider_unavailable", "active", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e.exec(`DELETE FROM events`)
			e.exec(`UPDATE connections SET status = 'active', last_error = NULL, access_token_expires_at = now() - interval '1 minute',
				refresh_lease_until = NULL, refresh_lease_id = NULL`)
			failure = tc.err
			r := e.do(c, "POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}})
			if r.Status != tc.status || r.str("code") != tc.code {
				t.Fatalf("answer %d %s; want %d %s", r.Status, r.Raw, tc.status, tc.code)
			}
			var status string
			var lastError *string
			var lease *string
			if err := e.st.Pool().QueryRow(ctx, `SELECT status, last_error, refresh_lease_id FROM connections`).Scan(&status, &lastError, &lease); err != nil {
				t.Fatal(err)
			}
			if status != tc.connStatus {
				t.Fatalf("connection is %s, want %s", status, tc.connStatus)
			}
			if (tc.lastError == "") != (lastError == nil) || (lastError != nil && *lastError != tc.lastError) {
				t.Fatalf("last_error %v, want %q", lastError, tc.lastError)
			}
			if lease != nil {
				t.Fatal("the refresh lease was not released")
			}
			var n int
			_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM events WHERE type = 'connection.needs_reauth'`).Scan(&n)
			if (tc.reason != "") != (n == 1) {
				t.Fatalf("%d needs_reauth events for reason %q", n, tc.reason)
			}
			if tc.reason != "" {
				var reason string
				_ = e.st.Pool().QueryRow(ctx, `SELECT payload->>'reason' FROM events WHERE type = 'connection.needs_reauth'`).Scan(&reason)
				if reason != tc.reason {
					t.Fatalf("event reason %q, want %q", reason, tc.reason)
				}
			}
		})
	}
}

// switchable fails Refresh with the error pointed to, if it is set.
type switchable struct {
	provider.Adapter
	fail **provider.Error
}

func (s *switchable) Refresh(ctx context.Context, rt secret.RefreshToken) (*provider.Tokens, error) {
	if *s.fail != nil && (*s.fail).Kind != 0 {
		return nil, *s.fail
	}
	return s.Adapter.Refresh(ctx, rt)
}

// switchableExchange fails ExchangeCode with the error pointed to, if it is set.
type switchableExchange struct {
	provider.Adapter
	fail **provider.Error
}

func (s *switchableExchange) ExchangeCode(ctx context.Context, code, verifier string) (*provider.Tokens, error) {
	if *s.fail != nil {
		return nil, *s.fail
	}
	return s.Adapter.ExchangeCode(ctx, code, verifier)
}

// The same table at the code exchange of POST /connections/complete: a code
// the provider rejects is invalid_completion (R30); a response without refresh
// token or ID token, or a rejected client, is provider_error; an unreachable
// provider is provider_unavailable. No connection is created in any case.
func TestProviderErrorMappingAtCompletion(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	kr, _ := crypto.NewKeyring(1, map[int][]byte{1: bytes.Repeat([]byte{0xab}, 32)})
	var failure *provider.Error
	adapters := map[string]provider.Adapter{}
	for id, a := range e.adapters {
		adapters[id] = &switchableExchange{Adapter: a, fail: &failure}
	}
	svc := service.New(e.cfg, e.st, kr, adapters, e.log)
	handler := recorded(api.New(svc, auth.NewVerifier(e.cfg, nil), e.log, func(context.Context) error { return nil }).Callers())
	c := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api"), via: handler}

	for _, tc := range []struct {
		name   string
		err    *provider.Error
		status int
		code   string
	}{
		{"invalid_grant", provider.Classify(400, "invalid_grant"), 422, "invalid_completion"},
		{"no refresh token", &provider.Error{Kind: provider.KindClient, Code: "missing_refresh_token", Status: 200}, 502, "provider_error"},
		{"no ID token", &provider.Error{Kind: provider.KindClient, Code: "missing_id_token", Status: 200}, 502, "provider_error"},
		{"invalid_client", provider.Classify(401, "invalid_client"), 502, "provider_error"},
		{"5xx", provider.Classify(502, ""), 503, "provider_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}, "return_url": returnA})
			if a.Status != 200 {
				t.Fatalf("authorize: %d %s", a.Status, a.Raw)
			}
			loc := e.consent(a.str("authorize_url"), "anna@gmail.test", nil)
			failure = tc.err
			r := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)})
			failure = nil
			if r.Status != tc.status || r.str("code") != tc.code {
				t.Fatalf("answer %d %s; want %d %s", r.Status, r.Raw, tc.status, tc.code)
			}
			var n int
			_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM connections`).Scan(&n)
			if n != 0 {
				t.Fatalf("%d connection(s) created by a failed completion", n)
			}
		})
	}
}
