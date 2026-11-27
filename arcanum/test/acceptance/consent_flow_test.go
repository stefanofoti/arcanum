package acceptance

import (
	"context"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/config"
)

const scopeReadonly = "https://www.googleapis.com/auth/drive.readonly"

func anna(e *env) call {
	return call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api")}
}

// callback calls the public listener as the browser does after the consent.
func (e *env) callback(query string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	e.public.ServeHTTP(rec, httptest.NewRequest("GET", "/v1/oauth/callback"+query, nil))
	return rec
}

func stateOf(t *testing.T, authorizeURL string) string {
	t.Helper()
	u, _ := url.Parse(authorizeURL)
	if u.Query().Get("state") == "" {
		t.Fatalf("no state in %s", authorizeURL)
	}
	return u.Query().Get("state")
}

// WP 2.5, POST /connections/authorize: every refusal of section 6.3, each with
// its code, and no consent state left behind.
func TestAuthorizeRefusals(t *testing.T) {
	e := newEnv(t)
	// A second integration on another OAuth client that app1-ingest holds, to
	// refuse a delegation that crosses clients.
	e.cfg.Callers[1].Integrations = append(e.cfg.Callers[1].Integrations, "app2-appdata")
	body := func(over map[string]any) map[string]any {
		b := map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}, "return_url": returnA}
		for k, v := range over {
			if v == nil {
				delete(b, k)
			} else {
				b[k] = v
			}
		}
		return b
	}
	deleg := func(caller string, ints ...string) []map[string]any {
		return []map[string]any{{"caller": caller, "integrations": ints}}
	}
	cases := []struct {
		name   string
		call   call
		body   map[string]any
		status int
		code   string
	}{
		{"no user JWT", call{realm: "realm-a", caller: "app1-backend"}, body(nil), 401, "invalid_user_token"},
		{"no integration", anna(e), body(map[string]any{"integration": nil}), 422, "invalid_request"},
		{"unknown integration", anna(e), body(map[string]any{"integration": "nope"}), 403, "caller_not_allowed"},
		{"integration of another caller", anna(e), body(map[string]any{"integration": "app2-appdata"}), 403, "caller_not_allowed"},
		{"tenant owner", anna(e), body(map[string]any{"owner": map[string]string{"type": "tenant", "id": "t1"}}), 422, "invalid_request"},
		{"unknown owner type", anna(e), body(map[string]any{"owner": map[string]string{"type": "robot"}}), 422, "invalid_request"},
		{"owner is another user", anna(e), body(map[string]any{"owner": map[string]string{"type": "user", "id": "user-bob"}}), 403, "owner_mismatch"},
		{"no return URL", anna(e), body(map[string]any{"return_url": nil}), 403, "return_url_not_allowed"},
		{"return URL with a path added", anna(e), body(map[string]any{"return_url": returnA + "/x"}), 403, "return_url_not_allowed"},
		{"return URL with a query", anna(e), body(map[string]any{"return_url": returnA + "?a=1"}), 403, "return_url_not_allowed"},
		{"return URL in another case", anna(e), body(map[string]any{"return_url": strings.ToUpper(returnA)}), 403, "return_url_not_allowed"},
		{"return URL on http", anna(e), body(map[string]any{"return_url": "http://app1.realm-a.test/connections/result"}), 403, "return_url_not_allowed"},
		{"return URL of another caller", anna(e), body(map[string]any{"return_url": "https://app2.realm-a.test/connections/result"}), 403, "return_url_not_allowed"},
		{"delegation to a caller outside may_delegate_to", anna(e), body(map[string]any{"delegations": deleg("app2-backend", "app2-appdata")}), 403, "delegation_not_allowed"},
		{"delegation to an undefined caller", anna(e), body(map[string]any{"delegations": deleg("ghost", "drive-file")}), 403, "delegation_not_allowed"},
		{"delegation without integrations", anna(e), body(map[string]any{"delegations": deleg("app1-ingest")}), 403, "delegation_not_allowed"},
		{"delegation of an integration the target lacks", anna(e), body(map[string]any{"delegations": deleg("app1-ingest", "nope")}), 403, "delegation_not_allowed"},
		{"delegation across OAuth clients", anna(e), body(map[string]any{"delegations": deleg("app1-ingest", "app2-appdata")}), 403, "delegation_not_allowed"},
		{"unknown field in the body", anna(e), body(map[string]any{"surprise": 1}), 422, "invalid_request"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := e.do(tc.call, "POST", "/v1/connections/authorize", tc.body)
			if r.Status != tc.status || r.str("code") != tc.code {
				t.Fatalf("%d %s; want %d %s", r.Status, r.Raw, tc.status, tc.code)
			}
		})
	}
	var n int
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM oauth_states`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d consent state(s) left by refused requests", n)
	}

	// A suspended owner is refused, and no state is created.
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.exec(`UPDATE connections SET status = 'suspended', status_before_suspension = 'active'`)
	if r := e.do(anna(e), "POST", "/v1/connections/authorize", body(nil)); r.Status != 403 || r.str("code") != "owner_suspended" {
		t.Fatalf("suspended owner: %d %s", r.Status, r.Raw)
	}
}

// Each state is single-use and short-lived; a consent URL carries a state that
// is a fresh random value (the database keeps only its hash).
func TestAuthorizeStateIsRandomAndHashed(t *testing.T) {
	e := newEnv(t)
	a1 := e.do(anna(e), "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	a2 := e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-bob", "app1-api")},
		"POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	s1, s2 := stateOf(t, a1.str("authorize_url")), stateOf(t, a2.str("authorize_url"))
	if s1 == s2 || len(s1) < 40 {
		t.Fatalf("states %q %q", s1, s2)
	}
	var ids []string
	rows, _ := e.st.Pool().Query(context.Background(), `SELECT id FROM oauth_states`)
	for rows.Next() {
		var id string
		_ = rows.Scan(&id)
		ids = append(ids, id)
	}
	if slices.Contains(ids, s1) || slices.Contains(ids, s2) || len(ids) != 2 {
		t.Fatalf("the database holds the state itself, or not two rows: %v", ids)
	}
	exp, _ := time.Parse(time.RFC3339, a1.str("expires_at"))
	if d := time.Until(exp); d < 9*time.Minute || d > 10*time.Minute+5*time.Second {
		t.Fatalf("a pending state lives %v, want 10 minutes", d)
	}
}

// WP 2.5, GET /oauth/callback: every outcome of section 6.4.
func TestCallbackOutcomes(t *testing.T) {
	e := newEnv(t)
	authorize := func() string {
		a := e.do(anna(e), "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
		return stateOf(t, a.str("authorize_url"))
	}
	headers := func(rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Header().Get("Cache-Control") != "no-store" || rec.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("headers %v", rec.Header())
		}
		for k, want := range map[string]string{
			"X-Content-Type-Options":    "nosniff",
			"X-Frame-Options":           "DENY",
			"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
		} {
			if got := rec.Header().Get(k); got != want {
				t.Fatalf("%s = %q, want %q", k, got, want)
			}
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Fatalf("Content-Security-Policy %q", csp)
		}
	}
	// No state, unknown state: no return URL to trust, so a page, not a redirect.
	for name, q := range map[string]string{"no state": "?code=x", "empty query": "", "unknown state": "?state=nope&code=x"} {
		rec := e.callback(q)
		headers(rec)
		if rec.Code != 400 || rec.Header().Get("Location") != "" || !strings.Contains(rec.Header().Get("Content-Type"), "text/html") {
			t.Fatalf("%s: %d %v", name, rec.Code, rec.Header())
		}
	}

	// Denied, or an error from the provider, or no code: consent_denied, and the state is used.
	for name, q := range map[string]string{"error": "&error=access_denied", "no code": ""} {
		st := authorize()
		rec := e.callback("?state=" + st + q)
		headers(rec)
		if rec.Code != 302 || rec.Header().Get("Location") != returnA+"?code=consent_denied&status=error" {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Header().Get("Location"))
		}
		if again := e.callback("?state=" + st + "&code=x"); again.Code != 400 {
			t.Fatalf("%s: a used state answered %d", name, again.Code)
		}
	}

	// Expired state: state_expired, and the state is used.
	st := authorize()
	e.exec(`UPDATE oauth_states SET expires_at = now() - interval '1 second'`)
	rec := e.callback("?state=" + st + "&code=x")
	if rec.Code != 302 || rec.Header().Get("Location") != returnA+"?code=state_expired&status=error" {
		t.Fatalf("expired: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	e.exec(`DELETE FROM oauth_states`)

	// Success: the browser gets a completion code and nothing else; the provider
	// code is not in the URL, no connection exists yet (R1); the state is single-use.
	a := e.do(anna(e), "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	loc := e.consent(a.str("authorize_url"), "anna@gmail.test", nil)
	u, _ := url.Parse(loc)
	if len(u.Query()) != 1 || !strings.HasPrefix(u.Query().Get("completion"), "cmp_") || u.Query().Get("state") != "" {
		t.Fatalf("success redirect: %s", loc)
	}
	var n int
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM connections`).Scan(&n)
	if n != 0 {
		t.Fatal("the callback created a connection (R1)")
	}
	var plain bool
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT provider_code IS NOT NULL AND position('mock-code-'::bytea in provider_code) = 0 FROM oauth_states`).Scan(&plain)
	if !plain {
		t.Fatal("the provider code is stored in clear")
	}
	if again := e.callback("?state=" + stateOf(t, a.str("authorize_url")) + "&code=x"); again.Code != 400 {
		t.Fatalf("a state used for a completion answered %d", again.Code)
	}
}

// Completion codes live 5 minutes and work once; after that, invalid_completion.
func TestCompletionExpires(t *testing.T) {
	e := newEnv(t)
	c := anna(e)
	a := e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	completion := completionOf(t, e.consent(a.str("authorize_url"), "anna@gmail.test", nil))
	e.exec(`UPDATE oauth_states SET expires_at = now() - interval '1 second'`)
	r := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completion})
	if r.Status != 422 || r.str("code") != "invalid_completion" {
		t.Fatalf("expired completion: %d %s", r.Status, r.Raw)
	}
	var n int
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM connections`).Scan(&n)
	if n != 0 {
		t.Fatal("an expired completion created a connection")
	}
	for name, body := range map[string]any{"empty": map[string]string{"completion": ""}, "missing": map[string]string{}} {
		if r := e.do(c, "POST", "/v1/connections/complete", body); r.Status != 422 {
			t.Fatalf("%s: %d %s", name, r.Status, r.Raw)
		}
	}
}

// Incremental scopes: a second integration on the same OAuth client asks only
// for what is missing, the consent adds to the grant, and both integrations
// are satisfied afterwards.
func TestIncrementalScopes(t *testing.T) {
	e := newEnv(t)
	e.cfg.Integrations = append(e.cfg.Integrations, config.Integration{ID: "drive-readonly", OAuthClient: "google-app1", Scopes: []string{scopeReadonly}, OwnerTypes: []string{"user"}})
	e.cfg.Callers[0].Integrations = append(e.cfg.Callers[0].Integrations, "drive-readonly")
	c := anna(e)
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	tok := func(integration string) resp {
		return e.do(c, "POST", "/v1/tokens", map[string]any{"integration": integration, "owner": map[string]string{"type": "user"}})
	}
	if r := tok("drive-file"); r.Status != 200 {
		t.Fatalf("first integration: %d %s", r.Status, r.Raw)
	}
	if r := tok("drive-readonly"); r.Status != 409 || r.str("code") != "insufficient_scope" {
		t.Fatalf("second integration before consent: %d %s", r.Status, r.Raw)
	}
	a := e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-readonly", "return_url": returnA})
	u, _ := url.Parse(a.str("authorize_url"))
	q := u.Query()
	if q.Get("include_granted_scopes") != "true" || q.Get("login_hint") != "anna@gmail.test" || q.Get("prompt") != "consent" ||
		!slices.Contains(strings.Fields(q.Get("scope")), scopeReadonly) {
		t.Fatalf("incremental consent URL: %s", u.RawQuery)
	}
	r := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, e.consent(a.str("authorize_url"), "anna@gmail.test", nil))})
	if r.Status != 200 {
		t.Fatalf("complete: %d %s", r.Status, r.Raw)
	}
	scopes, _ := r.Body["granted_scopes"].([]any)
	if !slices.Contains(scopes, any(scopeDrive)) || !slices.Contains(scopes, any(scopeReadonly)) {
		t.Fatalf("granted scopes after the incremental consent: %v", scopes)
	}
	for _, in := range []string{"drive-file", "drive-readonly"} {
		if r := tok(in); r.Status != 200 {
			t.Fatalf("%s after the incremental consent: %d %s", in, r.Status, r.Raw)
		}
	}
	var n int
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM connections`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d connections; the consent must update the existing one", n)
	}
}
