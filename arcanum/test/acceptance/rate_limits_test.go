package acceptance

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/api"
	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/config"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/providermock"
	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

// limited returns a service and caller API on the env's database with the
// limits set by set (the harness runs with limits no test reaches).
func (e *env) limited(adapters map[string]provider.Adapter, set func(*config.RateLimits)) (*service.Service, http.Handler) {
	e.t.Helper()
	set(&e.cfg.RateLimits)
	if adapters == nil {
		adapters = e.adapters
	}
	kr, _ := crypto.NewKeyring(1, map[int][]byte{1: bytes.Repeat([]byte{0xab}, 32)})
	svc := service.New(e.cfg, e.st, kr, adapters, e.log)
	return svc, recorded(api.New(svc, auth.NewVerifier(e.cfg, nil), e.log, func(context.Context) error { return nil }).Callers())
}

// raw calls a handler and returns the recorder, for the headers.
func (e *env) raw(h http.Handler, c call, method, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://arcanum:8443"+path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.caller != "" {
		req.Header.Set("Authorization", "Bearer "+e.serviceToken(c.realm, c.caller))
	}
	if c.user != "" {
		req.Header.Set("X-User-Token", c.user)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func isLimited(rec *httptest.ResponseRecorder, limit string) bool {
	return rec.Code == 429 && strings.Contains(rec.Body.String(), `"code":"rate_limited"`) && strings.Contains(rec.Body.String(), `"limit":"`+limit+`"`)
}

const tokenBody = `{"integration":"drive-file","owner":{"type":"user"}}`

// OP4: POST /tokens per caller, with a burst, overridable per caller; a caller
// over its limit does not take anything from another.
func TestRateLimitTokens(t *testing.T) {
	e := newEnv(t)
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	app2 := e.connect("realm-a", "user-bob", "bob@gmail.test", nil) // on app1's client; app2-backend has none: use app1-backend for both users
	_ = app2
	svc, h := e.limited(nil, func(r *config.RateLimits) { r.TokensPerSecond, r.TokensBurst = 0.01, 5 })
	c := anna(e)
	for i := 0; i < 5; i++ {
		if rec := e.raw(h, c, "POST", "/v1/tokens", tokenBody); rec.Code != 200 {
			t.Fatalf("request %d of the burst: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	rec := e.raw(h, c, "POST", "/v1/tokens", tokenBody)
	if !isLimited(rec, "tokens") || rec.Header().Get("Retry-After") == "" || rec.Header().Get("Content-Type") != "application/problem+json" {
		t.Fatalf("over the limit: %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
	if ra := rec.Header().Get("Retry-After"); ra != "100" { // one token at 0.01 per second
		t.Fatalf("Retry-After %q, want 100 seconds", ra)
	}
	// Another caller has its own bucket.
	other := call{realm: "realm-a", caller: "app2-backend", user: e.userToken("realm-a", "user-anna", "app2-api")}
	if rec := e.raw(h, other, "POST", "/v1/tokens", `{"integration":"app2-appdata","owner":{"type":"user"}}`); rec.Code == 429 {
		t.Fatalf("app2-backend limited by app1-backend's traffic: %s", rec.Body.String())
	}
	// Only /tokens is limited by this bucket.
	if rec := e.raw(h, c, "GET", "/v1/integrations", ""); rec.Code != 200 {
		t.Fatalf("GET /integrations: %d", rec.Code)
	}
	if got := svc.Metrics().Value("arcanum_rate_limited_total", "limit", "tokens", "caller", "app1-backend"); got != 1 {
		t.Fatalf("rate_limited counter %v", got)
	}

	// A caller's own values override the default.
	e.cfg.Callers[0].RateLimits = &config.CallerRateLimits{TokensPerSecond: 0.01, TokensBurst: 2}
	_, h2 := e.limited(nil, func(r *config.RateLimits) {})
	for i := 0; i < 2; i++ {
		if rec := e.raw(h2, c, "POST", "/v1/tokens", tokenBody); rec.Code != 200 {
			t.Fatalf("override, request %d: %d", i, rec.Code)
		}
	}
	if rec := e.raw(h2, c, "POST", "/v1/tokens", tokenBody); !isLimited(rec, "tokens") {
		t.Fatalf("override burst of 2 not applied: %d", rec.Code)
	}
}

// OP4: authorize 10 per minute per (caller, user), and at most 10 pending states.
func TestRateLimitAuthorize(t *testing.T) {
	e := newEnv(t)
	_, h := e.limited(nil, func(r *config.RateLimits) { r.AuthorizePerMinute = 3 })
	body := `{"integration":"drive-file","return_url":"` + returnA + `"}`
	for i := 0; i < 3; i++ {
		if rec := e.raw(h, anna(e), "POST", "/v1/connections/authorize", body); rec.Code != 200 {
			t.Fatalf("authorize %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	rec := e.raw(h, anna(e), "POST", "/v1/connections/authorize", body)
	if !isLimited(rec, "authorize") || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("4th authorize: %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
	var n int
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM oauth_states`).Scan(&n)
	if n != 3 {
		t.Fatalf("%d states; a limited request must create none", n)
	}
	// Another user of the same caller is not affected.
	if rec := e.raw(h, bob(e), "POST", "/v1/connections/authorize", body); rec.Code != 200 {
		t.Fatalf("another user: %d %s", rec.Code, rec.Body.String())
	}

	// At most ten pending states, however slowly they are asked for.
	e2 := newEnv(t)
	_, h2 := e2.limited(nil, func(r *config.RateLimits) {})
	for i := 0; i < service.MaxPendingStates; i++ {
		if rec := e2.raw(h2, anna(e2), "POST", "/v1/connections/authorize", body); rec.Code != 200 {
			t.Fatalf("pending %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	rec = e2.raw(h2, anna(e2), "POST", "/v1/connections/authorize", body)
	if !isLimited(rec, "pending_states") || rec.Header().Get("Retry-After") != "600" {
		t.Fatalf("11th pending state: %d %v %s", rec.Code, rec.Header(), rec.Body.String())
	}
	// POST /tokens at the cap still answers connection_required, without a link.
	rec = e2.raw(h2, anna(e2), "POST", "/v1/tokens", `{"integration":"drive-file","return_url":"`+returnA+`"}`)
	if rec.Code != 409 || !strings.Contains(rec.Body.String(), "connection_required") {
		t.Fatalf("tokens at the cap: %d %s", rec.Code, rec.Body.String())
	}
}

// OP4: provider refreshes per connection, 3 then one every 5 minutes. Above
// that the cached token is returned if it has life left; otherwise 429.
func TestRateLimitProviderRefresh(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	_, h := e.limited(nil, func(r *config.RateLimits) { r.RefreshBurst, r.RefreshRefill = 3, time.Hour })
	c := anna(e)
	expire := func(left string) {
		e.exec(`UPDATE connections SET access_token_expires_at = now() + $2::interval WHERE id = $1`, conn.str("id"), left)
	}
	for i := 0; i < 3; i++ {
		expire("-1 minute")
		if rec := e.raw(h, c, "POST", "/v1/tokens", tokenBody); rec.Code != 200 {
			t.Fatalf("refresh %d: %d %s", i, rec.Code, rec.Body.String())
		}
	}
	if n := e.mock.Stats().Refreshes; n != 3 {
		t.Fatalf("%d provider refreshes, want 3", n)
	}
	// Above the limit with a token that has two minutes left (the default asks for five):
	// the cached token comes back, with no provider call.
	expire("2 minutes")
	rec := e.raw(h, c, "POST", "/v1/tokens", tokenBody)
	if rec.Code != 200 || e.mock.Stats().Refreshes != 3 {
		t.Fatalf("cached token above the limit: %d %s, refreshes %d", rec.Code, rec.Body.String(), e.mock.Stats().Refreshes)
	}
	// With no usable token: 429 and a wait.
	expire("-1 minute")
	rec = e.raw(h, c, "POST", "/v1/tokens", tokenBody)
	if !isLimited(rec, "refresh") || rec.Header().Get("Retry-After") == "" || e.mock.Stats().Refreshes != 3 {
		t.Fatalf("expired token above the limit: %d %v %s, refreshes %d", rec.Code, rec.Header(), rec.Body.String(), e.mock.Stats().Refreshes)
	}
	// The limit is per connection.
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE owner_id = 'user-bob'`)
	if rec := e.raw(h, bob(e), "POST", "/v1/tokens", tokenBody); rec.Code != 200 {
		t.Fatalf("another connection: %d %s", rec.Code, rec.Body.String())
	}
}

// Fifty waiters on one refresh take one token of the connection's bucket, not fifty.
func TestRateLimitRefreshIsPerRefreshNotPerWaiter(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	_, h := e.limited(nil, func(r *config.RateLimits) { r.RefreshBurst, r.RefreshRefill = 1, time.Hour })
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, conn.str("id"))
	e.mock.Configure(providermock.Settings{DelayMS: 300})
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if rec := e.raw(h, anna(e), "POST", "/v1/tokens", tokenBody); rec.Code != 200 {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 || e.mock.Stats().Refreshes != 1 {
		t.Fatalf("%d of 50 refused, %d provider calls", bad.Load(), e.mock.Stats().Refreshes)
	}
}

// slowRefresh counts the refreshes under way.
type slowRefresh struct {
	provider.Adapter
	cur, max *atomic.Int32
}

func (s *slowRefresh) Refresh(ctx context.Context, rt secret.RefreshToken) (*provider.Tokens, error) {
	n := s.cur.Add(1)
	for {
		m := s.max.Load()
		if n <= m || s.max.CompareAndSwap(m, n) {
			break
		}
	}
	time.Sleep(150 * time.Millisecond)
	defer s.cur.Add(-1)
	return s.Adapter.Refresh(ctx, rt)
}

// OP4: concurrent calls per provider; the others wait for a place.
func TestRateLimitProviderConcurrency(t *testing.T) {
	e := newEnv(t)
	const users = 10
	for i := 0; i < users; i++ {
		e.connect("realm-a", fmt.Sprintf("user-%d", i), fmt.Sprintf("u%d@gmail.test", i), nil)
	}
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute'`)
	var cur, max atomic.Int32
	adapters := map[string]provider.Adapter{}
	for id, a := range e.adapters {
		adapters[id] = &slowRefresh{Adapter: a, cur: &cur, max: &max}
	}
	_, h := e.limited(adapters, func(r *config.RateLimits) { r.ProviderConcurrency = 3 })
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < users; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", fmt.Sprintf("user-%d", i), "app1-api")}
			if rec := e.raw(h, c, "POST", "/v1/tokens", tokenBody); rec.Code != 200 {
				bad.Add(1)
			}
		}()
	}
	wg.Wait()
	if bad.Load() != 0 || max.Load() != 3 {
		t.Fatalf("%d refused; most concurrent provider calls %d, want 3", bad.Load(), max.Load())
	}
}

// OP4: 500 per second per process, before authentication; health checks are free.
func TestRateLimitRequestsPerProcess(t *testing.T) {
	e := newEnv(t)
	svc, h := e.limited(nil, func(r *config.RateLimits) { r.RequestsPerSecond = 5 })
	got401, got429 := 0, 0
	for i := 0; i < 20; i++ {
		rec := e.raw(h, call{}, "GET", "/v1/integrations", "")
		switch {
		case rec.Code == 401:
			got401++
		case isLimited(rec, "requests"):
			got429++
		}
	}
	if got401 < 5 || got401 > 6 || got429 < 14 {
		t.Fatalf("%d answered, %d limited of 20 against a limit of 5 per second", got401, got429)
	}
	for i := 0; i < 50; i++ {
		if rec := e.raw(h, call{}, "GET", "/healthz", ""); rec.Code != 200 {
			t.Fatalf("healthz limited: %d", rec.Code)
		}
	}
	if svc.Metrics().Value("arcanum_rate_limited_total", "limit", "requests", "caller", "") != float64(got429) {
		t.Fatal("counter does not match")
	}
}

// Every token decision has an audit row, and rows older than the retention are
// deleted (WP 2.10).
func TestAuditOfReleasesAndRetention(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	c := anna(e)
	n := 0
	decide := func(c call, body map[string]any) {
		e.tokens(c, body)
		n++
	}
	decide(c, nil)                                                                                                                       // success
	decide(c, map[string]any{"owner": map[string]string{"type": "user", "id": "user-bob"}})                                              // owner_mismatch
	decide(call{realm: "realm-a", caller: "app1-ingest"}, map[string]any{"owner": map[string]string{"type": "user", "id": "user-anna"}}) // delegation_required
	decide(bob(e), nil)                                                                                                                  // connection_required
	e.exec(`UPDATE connections SET granted_scopes = ARRAY['openid']`)
	decide(c, nil) // insufficient_scope
	rows, _ := e.st.Repo().AuditRows(ctx)
	count := 0
	for _, r := range rows {
		if r.Action == "token.release" {
			count++
		}
	}
	if count != n {
		t.Fatalf("%d audit rows for %d token decisions", count, n)
	}

	e.exec(`INSERT INTO audit_log (caller, action, outcome, created_at) VALUES
		('x', 'old', 'success', now() - interval '401 days'), ('x', 'recent', 'success', now() - interval '399 days')`)
	if err := e.st.PurgeExpired(ctx, 7*24*time.Hour, 400*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	rows, _ = e.st.Repo().AuditRows(ctx)
	var old, recent bool
	for _, r := range rows {
		old = old || r.Action == "old"
		recent = recent || r.Action == "recent"
	}
	if old || !recent {
		t.Fatalf("retention: old kept %v, recent kept %v", old, recent)
	}
}

// The metrics of section 9.10 that exist: what they say, and what they never say.
func TestMetricsPage(t *testing.T) {
	e := newEnv(t)
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	e.exec(`UPDATE connections SET status = 'needs_reauth' WHERE owner_id = 'user-bob'`)
	_ = e.svc.Sync(context.Background(), false)
	r1 := e.tokenFor("realm-a", "user-anna") // success
	e.tokenFor("realm-a", "user-bob")        // reauth_required
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE owner_id = 'user-anna'`)
	e.mock.RemoveAccess("anna@gmail.test")
	e.tokenFor("realm-a", "user-anna") // refresh rejected

	var buf bytes.Buffer
	if err := e.svc.Metrics().Write(&buf); err != nil {
		t.Fatal(err)
	}
	page := buf.String()
	for _, want := range []string{
		`arcanum_token_releases_total{caller="app1-backend",outcome="success"} 1`,
		`arcanum_token_releases_total{caller="app1-backend",outcome="reauth_required"} 2`,
		`arcanum_connections{status="active"} 0`,
		`arcanum_connections{status="needs_reauth"} 2`,
		`arcanum_connections{status="suspended"} 0`,
		`arcanum_rows_per_master_key_version{version="1"} 2`,
		`arcanum_provider_refresh_total{outcome="reauth",code="invalid_grant"} 1`,
		`arcanum_provider_calls_in_flight{provider="google"} 0`,
		`# TYPE arcanum_token_releases_total counter`,
		`# TYPE arcanum_connections gauge`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	if !strings.Contains(page, "arcanum_keycloak_sync_age_seconds ") || strings.Contains(page, "arcanum_keycloak_sync_age_seconds -1") {
		t.Error("sync age missing or unset after a sync")
	}
	// Nothing that identifies a user or holds a token.
	for _, bad := range []string{"user-anna", "user-bob", "anna@", "bob@", r1.str("access_token"), "mock-rt", "conn_"} {
		if strings.Contains(page, bad) {
			t.Errorf("the page carries %q", bad)
		}
	}
	// And the handler a scrape reads.
	rec := httptest.NewRecorder()
	e.svc.Metrics().Handler().ServeHTTP(rec, httptest.NewRequest("GET", "/metrics", nil))
	if rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") || rec.Body.Len() == 0 {
		t.Fatalf("handler: %d %v", rec.Code, rec.Header())
	}
}
