package acceptance

import (
	"bytes"
	"context"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/api"
	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/providermock"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

func (e *env) tokens(c call, body map[string]any) resp {
	if body == nil {
		body = map[string]any{}
	}
	if _, ok := body["integration"]; !ok {
		body["integration"] = "drive-file"
	}
	return e.do(c, "POST", "/v1/tokens", body)
}

// WP 2.6: min_ttl_seconds. The default is five minutes; a caller may ask for
// more, up to 30 minutes, never for less, and a value out of range is refused.
func TestTokenMinTTL(t *testing.T) {
	e := newEnv(t)
	c := anna(e)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	setExpiry := func(in string) {
		e.exec(`UPDATE connections SET access_token_expires_at = now() + $2::interval WHERE id = $1`, conn.str("id"), in)
	}
	refreshes := func() int { return int(e.mock.Stats().Refreshes) }

	// Default 5 minutes: 4 minutes left is refreshed, 6 minutes is not.
	setExpiry("4 minutes")
	if r := e.tokens(c, nil); r.Status != 200 || refreshes() != 1 {
		t.Fatalf("4 min left: %d %s, refreshes %d", r.Status, r.Raw, refreshes())
	}
	setExpiry("6 minutes")
	if r := e.tokens(c, nil); r.Status != 200 || refreshes() != 1 {
		t.Fatalf("6 min left: %d %s, refreshes %d", r.Status, r.Raw, refreshes())
	}
	// A smaller value than the default does not lower it.
	setExpiry("4 minutes")
	if r := e.tokens(c, map[string]any{"min_ttl_seconds": 30}); r.Status != 200 || refreshes() != 2 {
		t.Fatalf("min_ttl 30 s with 4 min left: %d, refreshes %d", r.Status, refreshes())
	}
	// The cap: 30 minutes is accepted, 31 is not, and negative is not.
	if r := e.tokens(c, map[string]any{"min_ttl_seconds": 1800}); r.Status != 200 {
		t.Fatalf("min_ttl 1800: %d %s", r.Status, r.Raw)
	}
	for _, v := range []int{1801, 86400, -1} {
		if r := e.tokens(c, map[string]any{"min_ttl_seconds": v}); r.Status != 422 || r.str("code") != "invalid_request" {
			t.Fatalf("min_ttl %d: %d %s", v, r.Status, r.Raw)
		}
	}
}

// What a token answer carries and how it is marked (section 6.5).
func TestTokenResponse(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	c := anna(e)
	r := e.tokens(c, nil)
	if r.Status != 200 || r.str("token_type") != "Bearer" || r.str("connection_id") != conn.str("id") || r.str("access_token") == "" {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	ext, _ := r.Body["external_account"].(map[string]any)
	if ext["email"] != "anna@gmail.test" || ext["sub"] != providermock.Sub("anna@gmail.test") {
		t.Fatalf("external_account %v", ext)
	}
	if sc, _ := r.Body["scopes"].([]any); len(sc) == 0 {
		t.Fatalf("scopes %v", r.Body["scopes"])
	}
	// No refresh token and no data key in any answer, for any caller.
	for _, bad := range []string{"refresh_token", "data_key", "1//"} {
		if strings.Contains(string(r.Raw), bad) {
			t.Fatalf("the answer carries %q: %s", bad, r.Raw)
		}
	}
	// The answer is not cacheable (section 6.1).
	rec := httptest.NewRecorder()
	hr := httptest.NewRequest("POST", "http://arcanum:8443/v1/tokens", strings.NewReader(`{"integration":"drive-file"}`))
	hr.Header.Set("Content-Type", "application/json")
	hr.Header.Set("Authorization", "Bearer "+e.serviceToken("realm-a", "app1-backend"))
	hr.Header.Set("X-User-Token", c.user)
	e.callers.ServeHTTP(rec, hr)
	if rec.Code != 200 || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("%d, Cache-Control %q", rec.Code, rec.Header().Get("Cache-Control"))
	}
}

// The decisions of POST /tokens before any provider call (section 6.5), with
// the consent URL only when a user and a return URL are present (R12).
func TestTokenDecisions(t *testing.T) {
	e := newEnv(t)
	c := anna(e)
	noUser := call{realm: "realm-a", caller: "app1-backend"}
	e.cfg.Callers[1].Integrations = []string{"drive-file"}

	// No connection.
	r := e.tokens(c, map[string]any{"return_url": returnA})
	if r.Status != 409 || r.str("code") != "connection_required" || r.str("authorize_url") == "" || r.str("integration") != "drive-file" {
		t.Fatalf("no connection: %d %s", r.Status, r.Raw)
	}
	if r := e.tokens(c, nil); r.Status != 409 || r.str("authorize_url") != "" {
		t.Fatalf("no connection, no return URL: %d %s", r.Status, r.Raw)
	}
	// Without a user JWT, an owner is required, and a job needs a delegation.
	if r := e.tokens(noUser, nil); r.Status != 422 {
		t.Fatalf("no user, no owner: %d %s", r.Status, r.Raw)
	}
	if r := e.tokens(call{realm: "realm-a", caller: "app1-ingest"}, map[string]any{"owner": map[string]string{"type": "user", "id": "user-anna"}}); r.Status != 403 || r.str("code") != "delegation_required" {
		t.Fatalf("job, no connection: %d %s", r.Status, r.Raw)
	}
	// A return URL the caller does not own is refused before anything else.
	if r := e.tokens(c, map[string]any{"return_url": "https://elsewhere.test/x"}); r.Status != 403 || r.str("code") != "return_url_not_allowed" {
		t.Fatalf("foreign return URL: %d %s", r.Status, r.Raw)
	}

	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	// needs_reauth: 409 with a consent URL; suspended: 403 without one.
	e.exec(`UPDATE connections SET status = 'needs_reauth' WHERE id = $1`, conn.str("id"))
	r = e.tokens(c, map[string]any{"return_url": returnA})
	if r.Status != 409 || r.str("code") != "reauth_required" || r.str("authorize_url") == "" {
		t.Fatalf("needs_reauth: %d %s", r.Status, r.Raw)
	}
	if r := e.tokens(call{realm: "realm-a", caller: "app1-ingest"}, map[string]any{"owner": map[string]string{"type": "user", "id": "user-anna"}}); r.Status != 403 {
		t.Fatalf("job on needs_reauth without delegation: %d %s", r.Status, r.Raw)
	}
	e.exec(`UPDATE connections SET status = 'suspended', status_before_suspension = 'active' WHERE id = $1`, conn.str("id"))
	r = e.tokens(c, map[string]any{"return_url": returnA})
	if r.Status != 403 || r.str("code") != "owner_suspended" || r.str("authorize_url") != "" {
		t.Fatalf("suspended: %d %s", r.Status, r.Raw)
	}
	// The scopes the integration needs are not all granted.
	e.exec(`UPDATE connections SET status = 'active', status_before_suspension = NULL, granted_scopes = ARRAY['openid','email'] WHERE id = $1`, conn.str("id"))
	r = e.tokens(c, map[string]any{"return_url": returnA})
	if r.Status != 409 || r.str("code") != "insufficient_scope" || r.str("authorize_url") == "" {
		t.Fatalf("insufficient scope: %d %s", r.Status, r.Raw)
	}
	// Every refusal and the success are audited, with no token in the row.
	e.exec(`UPDATE connections SET granted_scopes = ARRAY['openid','email','https://www.googleapis.com/auth/drive.file'] WHERE id = $1`, conn.str("id"))
	tok := e.tokens(c, nil)
	if tok.Status != 200 {
		t.Fatalf("after repair: %d %s", tok.Status, tok.Raw)
	}
	rows, _ := e.st.Repo().AuditRows(context.Background())
	reasons := map[string]int{}
	success := 0
	for _, a := range rows {
		if a.Action != "token.release" {
			continue
		}
		if a.Outcome == "success" {
			success++
		} else {
			reasons[a.Reason]++
		}
		if strings.Contains(a.Reason, tok.str("access_token")) {
			t.Fatal("a token in the audit log")
		}
	}
	if success != 1 || reasons["connection_required"] < 1 || reasons["reauth_required"] < 1 || reasons["owner_suspended"] < 1 || reasons["insufficient_scope"] < 1 || reasons["delegation_required"] < 1 {
		t.Fatalf("audit: %d success, denied %v", success, reasons)
	}
}

// Two processes on one database (R5): the lease keeps the provider to one
// call, whichever process takes it, and the other reads the stored token.
func TestTokenLeaseAcrossProcesses(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, conn.str("id"))
	_, other := e.serviceWith(1, map[int]byte{1: 0xab})
	e.mock.Configure(providermock.Settings{DelayMS: 800})

	const n = 20
	results := make([]resp, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := anna(e)
			if i%2 == 1 {
				c.via = other
			}
			results[i] = e.tokens(c, nil)
		}()
	}
	wg.Wait()
	if got := e.mock.Stats().Refreshes; got != 1 {
		t.Fatalf("provider refresh calls across two processes: %d, want 1", got)
	}
	for i, r := range results {
		if r.Status != 200 || r.str("access_token") != results[0].str("access_token") {
			t.Fatalf("request %d: %d %s", i, r.Status, r.Raw)
		}
	}
}

// A holder that died leaves a lease that runs out; the next request refreshes
// (R5). A lease that is still running makes the others wait for its result.
func TestTokenLeaseOfADeadHolder(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute',
		refresh_lease_until = now() - interval '1 second', refresh_lease_id = 'dead' WHERE id = $1`, conn.str("id"))
	r := e.tokens(anna(e), nil)
	if r.Status != 200 || e.mock.Stats().Refreshes != 1 {
		t.Fatalf("expired lease: %d %s, refreshes %d", r.Status, r.Raw, e.mock.Stats().Refreshes)
	}
	var lease *string
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT refresh_lease_id FROM connections`).Scan(&lease)
	if lease != nil {
		t.Fatal("the lease was not cleared after the refresh")
	}

	// A live lease whose holder stores a token in the meantime: the waiter
	// returns it and calls nobody.
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute',
		refresh_lease_until = now() + interval '20 seconds', refresh_lease_id = 'alive'`)
	go func() {
		time.Sleep(300 * time.Millisecond)
		e.exec(`UPDATE connections SET access_token_expires_at = now() + interval '1 hour', refresh_lease_until = NULL, refresh_lease_id = NULL`)
	}()
	before := e.mock.Stats().Refreshes
	start := time.Now()
	r = e.tokens(anna(e), nil)
	// The token read is the one stored before (the holder only moved the expiry):
	// what matters is that the waiter did not call the provider and came back soon.
	if r.Status != 200 || e.mock.Stats().Refreshes != before || time.Since(start) > 5*time.Second {
		t.Fatalf("waiting on a live lease: %d %s, refreshes %d, %s", r.Status, r.Raw, e.mock.Stats().Refreshes-before, time.Since(start))
	}
}

// The access token and the refresh token never reach a log, at any level,
// on the paths that do log: a rejected client, a refresh that fails to
// decrypt, a refused request.
func TestTokensNeverLogged(t *testing.T) {
	e := newEnv(t)
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	kr, _ := crypto.NewKeyring(1, map[int][]byte{1: bytes.Repeat([]byte{0xab}, 32)})
	failure := &provider.Error{}
	adapters := map[string]provider.Adapter{}
	for id, a := range e.adapters {
		adapters[id] = &switchable{Adapter: a, fail: &failure}
	}
	svc := service.New(e.cfg, e.st, kr, adapters, log)
	h := recorded(api.New(svc, auth.NewVerifier(e.cfg, nil), log, func(context.Context) error { return nil }).Callers())

	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	c := anna(e)
	c.via = h
	expire := `UPDATE connections SET access_token_expires_at = now() - interval '1 minute', refresh_lease_until = NULL, refresh_lease_id = NULL WHERE id = $1`
	first := e.tokens(c, nil)
	e.exec(expire, conn.str("id"))
	second := e.tokens(c, nil)
	e.exec(expire, conn.str("id"))
	failure = provider.Classify(401, "invalid_client")
	e.tokens(c, nil) // logs: provider rejected the client
	failure = nil
	e.exec(`UPDATE connections SET access_token = refresh_token, access_token_expires_at = now() + interval '1 hour'`)
	e.tokens(c, nil) // logs: decryption failed
	e.exec(`UPDATE connections SET access_token = NULL, access_token_expires_at = now() - interval '1 minute'`)
	e.do(call{realm: "realm-a", caller: "app1-backend", via: h}, "POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user", "id": "user-anna"}})
	req := httptest.NewRequest("POST", "http://arcanum:8443/v1/tokens", nil)
	req.Header.Set("Authorization", "Bearer "+first.str("access_token")) // a provider token as a service token
	h.ServeHTTP(httptest.NewRecorder(), req)

	out := buf.String()
	if first.Status != 200 || second.Status != 200 || !strings.Contains(out, "provider rejected the client") || !strings.Contains(out, "decryption failed") {
		t.Fatalf("setup: %d %d; the log has %d bytes and misses the failure paths:\n%s", first.Status, second.Status, len(out), out)
	}
	for _, tok := range []string{first.str("access_token"), second.str("access_token")} {
		if strings.Contains(out, tok) {
			t.Fatal("an access token is in the log")
		}
	}
	if strings.Contains(out, "mock-rt-") {
		t.Fatal("a refresh token is in the log")
	}
}
