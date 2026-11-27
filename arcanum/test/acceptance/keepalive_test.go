package acceptance

import (
	"bytes"
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/providermock"
	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

func (e *env) age(connID, interval string) {
	e.t.Helper()
	e.exec(`UPDATE connections SET last_refresh_at = now() - $2::interval, created_at = now() - $2::interval WHERE id = $1`, connID, interval)
}

func (e *env) row(connID string) (status string, refreshedAt time.Time) {
	e.t.Helper()
	var at *time.Time
	if err := e.st.Pool().QueryRow(context.Background(), `SELECT status, last_refresh_at FROM connections WHERE id = $1`, connID).Scan(&status, &at); err != nil {
		e.t.Fatal(err)
	}
	if at != nil {
		refreshedAt = *at
	}
	return
}

// T10 without any job running (WP 2.9): the user withdraws access at the
// provider, and Arcanum finds it by itself within the daily keep-alive: the
// connection is needs_reauth and the event is there, with no request made.
func TestKeepAliveFindsRevokedAccess(t *testing.T) {
	e := newEnv(t)
	e.svc.EventSettle = 0
	ctx := context.Background()
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.mock.RemoveAccess("anna@gmail.test")

	// Younger than a day: nothing happens.
	e.age(conn.str("id"), "23 hours")
	if err := e.svc.KeepAliveRound(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.row(conn.str("id")); st != "active" || e.mock.Stats().Refreshes != 0 {
		t.Fatalf("a connection of 23 hours was refreshed: %s, %d", st, e.mock.Stats().Refreshes)
	}
	// A day old: refreshed, the provider rejects, needs_reauth.
	e.age(conn.str("id"), "25 hours")
	if err := e.svc.KeepAliveRound(ctx); err != nil {
		t.Fatal(err)
	}
	if st, _ := e.row(conn.str("id")); st != "needs_reauth" || e.mock.Stats().Refreshes != 1 {
		t.Fatalf("status %s, refreshes %d", st, e.mock.Stats().Refreshes)
	}
	be := &backend{e: e, realm: "realm-a", caller: "app1-backend"}
	ev := be.waitEvent("connection.needs_reauth")
	if ev["reason"] != "invalid_grant" || ev["connection"].(map[string]any)["id"] != conn.str("id") {
		t.Fatalf("event %v", ev)
	}
	// R11: no second attempt.
	_ = e.svc.KeepAliveRound(ctx)
	if e.mock.Stats().Refreshes != 1 {
		t.Fatalf("the keep-alive tried a needs_reauth connection again: %d", e.mock.Stats().Refreshes)
	}
	// The job that comes later learns it from POST /tokens, without a provider call.
	if r := e.tokenFor("realm-a", "user-anna"); r.str("code") != "reauth_required" || e.mock.Stats().Refreshes != 1 {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
}

// A healthy connection: the refresh is stored, the token is not released,
// nothing is audited, and the next round has nothing to do.
func TestKeepAliveKeepsTheGrantAlive(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.mock.Configure(providermock.Settings{RotateRefresh: true}) // a provider that rotates (Microsoft)
	e.age(conn.str("id"), "25 hours")
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '24 hours' WHERE id = $1`, conn.str("id"))
	before, _ := e.st.Repo().AuditRows(ctx)

	if err := e.svc.KeepAliveRound(ctx); err != nil {
		t.Fatal(err)
	}
	st, at := e.row(conn.str("id"))
	if st != "active" || time.Since(at) > time.Minute || e.mock.Stats().Refreshes != 1 {
		t.Fatalf("status %s, refreshed %v ago, %d refreshes", st, time.Since(at), e.mock.Stats().Refreshes)
	}
	if after, _ := e.st.Repo().AuditRows(ctx); len(after) != len(before) {
		t.Fatalf("a successful keep-alive wrote %d audit row(s)", len(after)-len(before))
	}
	// The access token it stored is usable at once, and the rotated refresh
	// token it stored works for the next refresh.
	if r := e.tokenFor("realm-a", "user-anna"); r.Status != 200 || e.mock.Stats().Refreshes != 1 {
		t.Fatalf("token after the keep-alive: %d %s, refreshes %d", r.Status, r.Raw, e.mock.Stats().Refreshes)
	}
	e.age(conn.str("id"), "25 hours")
	_ = e.svc.KeepAliveRound(ctx)
	if st, _ := e.row(conn.str("id")); st != "active" || e.mock.Stats().Refreshes != 2 {
		t.Fatalf("second keep-alive with the rotated token: %s, %d", st, e.mock.Stats().Refreshes)
	}
	// Nothing due now.
	_ = e.svc.KeepAliveRound(ctx)
	if e.mock.Stats().Refreshes != 2 {
		t.Fatal("a refreshed connection was refreshed again")
	}
}

// Suspended connections must not use their token; needs_reauth ones cannot
// refresh. Neither is touched, however old.
func TestKeepAliveSkipsSuspendedAndNeedsReauth(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	b := e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	c := e.connect("realm-a", "user-carl", "carl@gmail.test", nil)
	e.exec(`UPDATE connections SET status = 'suspended', status_before_suspension = 'active', suspended_at = now() WHERE id = $1`, a.str("id"))
	e.exec(`UPDATE connections SET status = 'needs_reauth' WHERE id = $1`, b.str("id"))
	for _, x := range []resp{a, b, c} {
		e.age(x.str("id"), "40 days")
	}
	if err := e.svc.KeepAliveRound(ctx); err != nil {
		t.Fatal(err)
	}
	if n := e.mock.Stats().Refreshes; n != 1 {
		t.Fatalf("%d refreshes, want only carl's", n)
	}
	if st, _ := e.row(a.str("id")); st != "suspended" {
		t.Fatalf("anna %s", st)
	}
	if st, _ := e.row(b.str("id")); st != "needs_reauth" {
		t.Fatalf("bob %s", st)
	}
}

// A provider failure that is not the user's leaves the connection active, is
// audited, and is not tried again at the next round.
func TestKeepAliveProviderFailure(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.age(conn.str("id"), "25 hours")
	failure := provider.Classify(503, "")
	adapters := map[string]provider.Adapter{}
	calls := 0
	for id, a := range e.adapters {
		adapters[id] = &countingFailure{Adapter: a, err: failure, calls: &calls}
	}
	kr, _ := crypto.NewKeyring(1, map[int][]byte{1: bytes.Repeat([]byte{0xab}, 32)})
	svc := service.New(e.cfg, e.st, kr, adapters, e.log)
	for i := 0; i < 3; i++ {
		if err := svc.KeepAliveRound(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if st, _ := e.row(conn.str("id")); st != "active" || calls != 1 {
		t.Fatalf("status %s, %d provider calls over three rounds, want 1", st, calls)
	}
	rows, _ := e.st.Repo().AuditRows(ctx)
	found := false
	for _, r := range rows {
		if r.Action == "connection.keepalive" && r.Outcome == "failed" && r.Reason == "provider_unavailable" && r.Caller == "arcanum:keepalive" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no audit row for the failed keep-alive: %v", rows)
	}
}

// Rounds are bounded and spread: 50 connections a round, oldest first.
func TestKeepAliveBatch(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var oldest string
	for i := 0; i < service.KeepAliveBatch+3; i++ {
		c := e.connect("realm-a", fmt.Sprintf("user-%02d", i), fmt.Sprintf("u%02d@gmail.test", i), nil)
		e.age(c.str("id"), fmt.Sprintf("%d hours", 100-i)) // user-00 is the oldest
		if i == 0 {
			oldest = c.str("id")
		}
	}
	_ = e.svc.KeepAliveRound(ctx)
	if n := e.mock.Stats().Refreshes; int(n) != service.KeepAliveBatch {
		t.Fatalf("%d refreshes in one round, want %d", n, service.KeepAliveBatch)
	}
	if _, at := e.row(oldest); time.Since(at) > time.Minute {
		t.Fatal("the oldest connection was not first")
	}
	_ = e.svc.KeepAliveRound(ctx)
	if n := e.mock.Stats().Refreshes; int(n) != service.KeepAliveBatch+3 {
		t.Fatalf("%d refreshes after two rounds, want %d", n, service.KeepAliveBatch+3)
	}
}

// A request that arrives while the keep-alive refreshes waits for it: one
// provider call (R5).
func TestKeepAliveAndRequestShareOneRefresh(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.age(conn.str("id"), "25 hours")
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 hour' WHERE id = $1`, conn.str("id"))
	e.mock.Configure(providermock.Settings{DelayMS: 600})
	done := make(chan error, 1)
	go func() { done <- e.svc.KeepAliveRound(context.Background()) }()
	time.Sleep(200 * time.Millisecond)
	r := e.tokenFor("realm-a", "user-anna")
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if r.Status != 200 || e.mock.Stats().Refreshes != 1 {
		t.Fatalf("%d %s, refreshes %d", r.Status, r.Raw, e.mock.Stats().Refreshes)
	}
}

// The scheduler of the service runs it: no call is made by the test.
func TestKeepAliveRunsInTheServiceLoop(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.age(conn.str("id"), "25 hours")
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.svc.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, at := e.row(conn.str("id")); time.Since(at) < time.Minute {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("the service loop did not run the keep-alive")
}

// The states of section 4.3: every arrow of the diagram, and that a repeated
// change does nothing twice.
func TestStateMachine(t *testing.T) {
	e := newEnv(t)
	e.svc.EventSettle = 0
	ctx := context.Background()
	sync := func() {
		t.Helper()
		if err := e.svc.Sync(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	status := func(id string) string { s, _ := e.row(id); return s }
	events := func(typ string) int {
		var n int
		_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM events WHERE type = $1`, typ).Scan(&n)
		return n
	}
	a := e.connect("realm-a", "user-anna", "anna@gmail.test", nil).str("id")

	// active -> suspended, twice: one event, one suspended_at.
	e.kc.set("realm-a", "user-anna", true, false)
	sync()
	var since time.Time
	_ = e.st.Pool().QueryRow(ctx, `SELECT suspended_at FROM connections WHERE id = $1`, a).Scan(&since)
	sync()
	var since2 time.Time
	_ = e.st.Pool().QueryRow(ctx, `SELECT suspended_at FROM connections WHERE id = $1`, a).Scan(&since2)
	if status(a) != "suspended" || events("connection.suspended") != 1 || !since.Equal(since2) {
		t.Fatalf("suspend twice: %s, %d events, %v %v", status(a), events("connection.suspended"), since, since2)
	}
	// suspended -> active, twice: one event.
	e.kc.set("realm-a", "user-anna", false, false)
	sync()
	sync()
	if status(a) != "active" || events("connection.restored") != 1 {
		t.Fatalf("restore twice: %s, %d events", status(a), events("connection.restored"))
	}
	// needs_reauth -> suspended -> needs_reauth (not active).
	e.exec(`UPDATE connections SET status = 'needs_reauth' WHERE id = $1`, a)
	e.kc.set("realm-a", "user-anna", true, false)
	sync()
	if status(a) != "suspended" {
		t.Fatalf("needs_reauth -> suspended: %s", status(a))
	}
	e.kc.set("realm-a", "user-anna", false, false)
	sync()
	if status(a) != "needs_reauth" {
		t.Fatalf("suspended -> needs_reauth: %s", status(a))
	}
	// needs_reauth -> active by a consent with the same account.
	c := anna(e)
	r := e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	loc := e.consent(r.str("authorize_url"), "anna@gmail.test", nil)
	if x := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)}); x.Status != 200 || status(a) != "active" {
		t.Fatalf("re-authorized: %d %s, status %s", x.Status, x.Raw, status(a))
	}
	// No state change from a state the table does not allow: a suspended
	// connection takes no consent and no token.
	e.exec(`UPDATE connections SET status = 'suspended', status_before_suspension = 'active', suspended_at = now() WHERE id = $1`, a)
	if r := e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA}); r.str("code") != "owner_suspended" {
		t.Fatalf("authorize while suspended: %d %s", r.Status, r.Raw)
	}
	// Revoked from each state: the row is gone, not stored as "revoked".
	for _, st := range []string{"active", "needs_reauth", "suspended"} {
		x := e.connect("realm-a", "user-zed-"+st, "zed-"+st+"@gmail.test", nil).str("id")
		e.exec(`UPDATE connections SET status = $2, status_before_suspension = CASE WHEN $2 = 'suspended' THEN 'active' END, suspended_at = CASE WHEN $2 = 'suspended' THEN now() END WHERE id = $1`, x, st)
		if r := e.do(call{realm: "realm-a", caller: "app1-backend"}, "DELETE", "/v1/connections/"+x, nil); r.Status != 204 {
			t.Fatalf("revoke from %s: %d %s", st, r.Status, r.Raw)
		}
		var n int
		_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM connections WHERE id = $1`, x).Scan(&n)
		if n != 0 {
			t.Fatalf("revoked from %s: row kept", st)
		}
	}
	var bad int
	_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM connections WHERE status NOT IN ('active','needs_reauth','suspended')`).Scan(&bad)
	if bad != 0 {
		t.Fatal("a status outside the three stored ones")
	}
}

// countingFailure fails every refresh and counts the calls.
type countingFailure struct {
	provider.Adapter
	err   *provider.Error
	calls *int
}

func (c *countingFailure) Refresh(context.Context, secret.RefreshToken) (*provider.Tokens, error) {
	*c.calls++
	return nil, c.err
}
