package acceptance

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stefanofoti/arcanum/arcanum/internal/api"
	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/config"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/keycloak"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// A connection whose OAuth client is no longer in the configuration: the
// integrating app renamed its client id, and the rows of the old id stayed
// (incident of 2026-11-29: a nil adapter, a panic in the keep-alive, a crash
// loop). These tests must pass without the panic recovery of the keep-alive.

// instance is another Arcanum on the same database and master key.
type instance struct {
	svc     *service.Service
	callers http.Handler
	public  http.Handler
}

func (e *env) instanceWith(cfg *config.Config, adapters map[string]provider.Adapter) *instance {
	e.t.Helper()
	kr, err := crypto.LoadKeyring(1, map[int]string{1: cfg.Keys.MasterKeys[0].File})
	if err != nil {
		e.t.Fatal(err)
	}
	svc := service.New(cfg, e.st, kr, adapters, e.log)
	svc.LeasePoll = e.svc.LeasePoll
	svc.EventSettle = 0
	svc.SetKeycloak(&keycloak.Client{TokenURL: cfg.KeycloakTokenURL, AdminURL: cfg.KeycloakAdminURL,
		ClientID: cfg.KeycloakSyncClientID, ClientSecret: "kc-sync-secret", HTTP: http.DefaultClient})
	a := api.New(svc, auth.NewVerifier(cfg, nil), e.log, func(ctx context.Context) error { return e.st.Pool().Ping(ctx) })
	return &instance{svc: svc, callers: recorded(a.Callers()), public: recorded(a.Public())}
}

// renamed is the instance after the integrating app renamed OAuth client old
// to renamed: same provider client, new id in Arcanum's configuration.
func (e *env) renamed(old, renamed string) *instance {
	e.t.Helper()
	cfg := *e.cfg
	cfg.OAuthClients = append([]config.OAuthClient(nil), e.cfg.OAuthClients...)
	cfg.Integrations = append([]config.Integration(nil), e.cfg.Integrations...)
	for i := range cfg.OAuthClients {
		if cfg.OAuthClients[i].ID == old {
			cfg.OAuthClients[i].ID = renamed
		}
	}
	for i := range cfg.Integrations {
		if cfg.Integrations[i].OAuthClient == old {
			cfg.Integrations[i].OAuthClient = renamed
		}
	}
	if err := cfg.Validate(); err != nil {
		e.t.Fatal(err)
	}
	adapters := map[string]provider.Adapter{}
	for id, a := range e.adapters {
		if id == old {
			id = renamed
		}
		adapters[id] = a
	}
	return e.instanceWith(&cfg, adapters)
}

// withoutAdapter is an instance whose configuration still has the client but
// that holds no adapter for it: the same nil lookup, on a path that a caller
// can reach (tokens, revoke, authorize, complete).
func (e *env) withoutAdapter(id string) *instance {
	e.t.Helper()
	adapters := map[string]provider.Adapter{}
	for k, a := range e.adapters {
		if k != id {
			adapters[k] = a
		}
	}
	return e.instanceWith(e.cfg, adapters)
}

func (e *env) connRow(id string) (status, lastError string, leased bool) {
	e.t.Helper()
	var le, lease *string
	err := e.st.Pool().QueryRow(context.Background(),
		`SELECT status, last_error, refresh_lease_id FROM connections WHERE id = $1`, id).Scan(&status, &le, &lease)
	if err != nil {
		e.t.Fatal(err)
	}
	if le != nil {
		lastError = *le
	}
	return status, lastError, lease != nil
}

// eventsOf lists the stored events of a connection (type and reason), read
// from the table: no caller can read the events of a client it does not use.
func (e *env) eventsOf(connID string) []string {
	e.t.Helper()
	rows, err := e.st.Pool().Query(context.Background(),
		`SELECT type || ':' || COALESCE(payload->>'reason', '') FROM events WHERE connection_id = $1 ORDER BY id`, connID)
	if err != nil {
		e.t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			e.t.Fatal(err)
		}
		out = append(out, s)
	}
	return out
}

func (e *env) hasAudit(want store.Audit) bool {
	e.t.Helper()
	rows, err := e.st.Repo().AuditRows(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	for _, r := range rows {
		if r.Action == want.Action && r.Outcome == want.Outcome && r.Reason == want.Reason &&
			(want.ConnectionID == "" || r.ConnectionID == want.ConnectionID) && (want.Caller == "" || r.Caller == want.Caller) {
			return true
		}
	}
	return false
}

// The incident: the keep-alive meets the row of the old client id. It does
// not panic; the connection is suspended with the reason, the lease is
// released, the event is recorded, and the next rounds leave it alone.
// Neither the Keycloak sync revives it while the client is missing; once the
// client is back in the configuration, the sync restores it.
func TestUnknownClientKeepAlive(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id := e.connect("realm-a", "user-anna", "anna@gmail.test", nil).str("id")
	e.age(id, "25 hours")
	after := e.renamed("google-app1", "google-app1-v2")

	if err := after.svc.KeepAliveRound(ctx); err != nil {
		t.Fatal(err)
	}
	if st, le, leased := e.connRow(id); st != "suspended" || le != "oauth_client_not_configured" || leased {
		t.Fatalf("after the keep-alive: status %s, last_error %q, leased %v", st, le, leased)
	}
	if n := e.mock.Stats().Refreshes; n != 0 {
		t.Fatalf("%d provider refreshes", n)
	}
	if evs := e.eventsOf(id); len(evs) != 2 || evs[1] != "connection.suspended:oauth_client_not_configured" {
		t.Fatalf("events %v", evs)
	}
	if !e.hasAudit(store.Audit{ConnectionID: id, Action: "connection.suspend", Outcome: "success", Reason: "oauth_client_not_configured"}) {
		t.Fatal("no audit row for the suspension")
	}
	// Later rounds and the Keycloak sync (the user is enabled) change nothing.
	for range 3 {
		if err := after.svc.KeepAliveRound(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if err := after.svc.Sync(ctx, true); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := e.connRow(id); st != "suspended" || len(e.eventsOf(id)) != 2 {
		t.Fatalf("after more rounds and a sync: %s, events %v", st, e.eventsOf(id))
	}
	// The integrating app asks for a token on the new client id: Anna has no
	// connection there. A stable code, not a 500.
	r := e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api"), via: after.callers},
		"POST", "/v1/tokens", map[string]any{"integration": "drive-file"})
	if r.Status != 409 || r.str("code") != "connection_required" {
		t.Fatalf("token on the new client id: %d %s", r.Status, r.Raw)
	}
	// The operator puts the old client id back: the next sync restores it.
	if err := e.svc.Sync(ctx, true); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := e.connRow(id); st != "active" {
		t.Fatalf("with the client back: %s", st)
	}
	if evs := e.eventsOf(id); len(evs) != 3 || evs[2] != "connection.restored:oauth_client_configured" {
		t.Fatalf("events %v", evs)
	}
	if r := e.tokenFor("realm-a", "user-anna"); r.Status != 200 {
		t.Fatalf("token with the client back: %d %s", r.Status, r.Raw)
	}
}

// The operator removes the rows of the old id: Arcanum has no adapter to
// revoke them at the provider, deletes them all the same and says so.
func TestUnknownClientRevoke(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.connect("realm-a", "user-anna", "anna@gmail.test", nil).str("id")
	b := e.connect("realm-a", "user-bob", "bob@gmail.test", nil).str("id")
	after := e.renamed("google-app1", "google-app1-v2")

	// By the operator.
	if err := after.svc.AdminRevoke(ctx, a, "ops", "client id renamed"); err != nil {
		t.Fatal(err)
	}
	// By the Keycloak sync: the user was deleted.
	e.kc.set("realm-a", "user-bob", false, true)
	if err := after.svc.Sync(ctx, true); err != nil {
		t.Fatal(err)
	}
	var n int
	_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM connections`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d connections left", n)
	}
	if got := e.mock.Stats().Revocations; got != 0 {
		t.Fatalf("%d provider revocations", got)
	}
	for id, reason := range map[string]string{a: "admin", b: "user_deleted"} {
		if !e.hasAudit(store.Audit{ConnectionID: id, Action: "connection.revoke", Outcome: "provider_revoke_skipped", Reason: reason}) {
			t.Fatalf("no provider_revoke_skipped audit row for %s", reason)
		}
		if evs := e.eventsOf(id); evs[len(evs)-1] != "connection.revoked:"+reason {
			t.Fatalf("events %v", evs)
		}
	}
}

// A configured client without an adapter, on the paths a caller reaches:
// a stable code, the connection suspended, the lease released.
func TestUnknownClientCallerPaths(t *testing.T) {
	e := newEnv(t)
	id := e.connect("realm-a", "user-anna", "anna@gmail.test", nil).str("id")
	// A consent started before the client went away.
	c := anna(e)
	auth := e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	completion := completionOf(t, e.consent(auth.str("authorize_url"), "anna@gmail.test", nil))
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, id)
	broken := e.withoutAdapter("google-app1")
	c.via = broken.callers

	check := func(what string, r resp, want int, code string) {
		t.Helper()
		if r.Status != want || r.str("code") != code {
			t.Fatalf("%s: %d %s", what, r.Status, r.Raw)
		}
	}
	check("token", e.do(c, "POST", "/v1/tokens", map[string]any{"integration": "drive-file"}), 503, "oauth_client_not_configured")
	if st, le, leased := e.connRow(id); st != "suspended" || le != "oauth_client_not_configured" || leased {
		t.Fatalf("after the token request: %s %q leased %v", st, le, leased)
	}
	// Again: the same code, not owner_suspended (the owner is not disabled).
	check("token again", e.do(c, "POST", "/v1/tokens", map[string]any{"integration": "drive-file"}), 503, "oauth_client_not_configured")
	check("authorize", e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA}),
		503, "oauth_client_not_configured")
	check("complete", e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completion}),
		503, "oauth_client_not_configured")
	if !e.hasAudit(store.Audit{Action: "token.release", Outcome: "denied", Reason: "oauth_client_not_configured"}) {
		t.Fatal("no audit row for the refused token")
	}
	// Revoke by the owner: deleted, no provider call, audited.
	check("revoke", e.do(c, "DELETE", "/v1/connections/"+id, nil), 204, "")
	if e.mock.Stats().Revocations != 0 {
		t.Fatal("a provider revocation without an adapter")
	}
	if !e.hasAudit(store.Audit{ConnectionID: id, Action: "connection.revoke", Outcome: "provider_revoke_skipped", Reason: "revoked_by_owner"}) {
		t.Fatal("no provider_revoke_skipped audit row")
	}
}

// The keep-alive and a token request on the same connection at once share
// one single-flight key; a panic there would be re-raised in a goroutine no
// one can recover. Neither panics, and every answer has a stable code.
func TestUnknownClientConcurrentRefresh(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	id := e.connect("realm-a", "user-anna", "anna@gmail.test", nil).str("id")
	broken := e.withoutAdapter("google-app1")
	c := anna(e)
	c.via = broken.callers
	for i := range 20 {
		e.exec(`UPDATE connections SET status = 'active', last_error = NULL, status_before_suspension = NULL, suspended_at = NULL,
			refresh_lease_id = NULL, refresh_lease_until = NULL, access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, id)
		e.age(id, "25 hours")
		var wg sync.WaitGroup
		start := make(chan struct{})
		codes := make([]string, 4)
		wg.Add(len(codes) + 1)
		go func() {
			defer wg.Done()
			<-start
			if err := broken.svc.KeepAliveRound(ctx); err != nil {
				t.Error(err)
			}
		}()
		for j := range codes {
			go func() {
				defer wg.Done()
				<-start
				codes[j] = e.do(c, "POST", "/v1/tokens", map[string]any{"integration": "drive-file"}).str("code")
			}()
		}
		close(start)
		wg.Wait()
		for _, code := range codes {
			if code != "oauth_client_not_configured" {
				t.Fatalf("round %d: codes %s", i, strings.Join(codes, ","))
			}
		}
		if st, _, leased := e.connRow(id); st != "suspended" || leased {
			t.Fatalf("round %d: %s leased %v", i, st, leased)
		}
	}
}

// The operator learns it before the users do: a gauge per unknown client id.
func TestUnknownClientMetric(t *testing.T) {
	e := newEnv(t)
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	after := e.renamed("google-app1", "google-app1-v2")
	var buf strings.Builder
	if err := after.svc.Metrics().Write(&buf); err != nil {
		t.Fatal(err)
	}
	if want := `arcanum_connections_unknown_client{oauth_client="google-app1"} 2`; !strings.Contains(buf.String(), want) {
		t.Fatalf("the page lacks %q:\n%s", want, buf.String())
	}
	buf.Reset()
	_ = e.svc.Metrics().Write(&buf)
	if strings.Contains(buf.String(), "arcanum_connections_unknown_client{") {
		t.Fatal("a gauge sample on an instance with every client configured")
	}
}

// A repeated complete of a consent whose client left the configuration
// meanwhile: the stable code, not a panic while building the view.
func TestUnknownClientCompleteRepeat(t *testing.T) {
	e := newEnv(t)
	c := anna(e)
	a := e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	completion := completionOf(t, e.consent(a.str("authorize_url"), "anna@gmail.test", nil))
	if r := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completion}); r.Status != 200 {
		t.Fatalf("complete: %d %s", r.Status, r.Raw)
	}
	c.via = e.renamed("google-app1", "google-app1-v2").callers
	r := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completion})
	if r.Status != 503 || r.str("code") != "oauth_client_not_configured" {
		t.Fatalf("repeated complete: %d %s", r.Status, r.Raw)
	}
}

// panicky panics where a handler calls it, outside any refresh.
type panicky struct{ provider.Adapter }

func (panicky) AuthorizeURL(provider.AuthorizeParams) string { panic("adapter bug") }

// A panic in a handler answers 500 internal_error, not a dropped connection,
// and the instance keeps serving.
func TestHandlerPanicAnswers500(t *testing.T) {
	e := newEnv(t)
	adapters := map[string]provider.Adapter{}
	for id, a := range e.adapters {
		adapters[id] = panicky{a}
	}
	c := anna(e)
	c.via = e.instanceWith(e.cfg, adapters).callers
	body := map[string]any{"integration": "drive-file", "return_url": returnA}
	for range 2 {
		if r := e.do(c, "POST", "/v1/connections/authorize", body); r.Status != 500 || r.str("code") != "internal_error" {
			t.Fatalf("authorize with a panicking adapter: %d %s", r.Status, r.Raw)
		}
	}
	if r := e.do(c, "GET", "/v1/integrations", nil); r.Status != 200 {
		t.Fatalf("after the panic: %d %s", r.Status, r.Raw)
	}
}
