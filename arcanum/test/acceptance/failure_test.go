package acceptance

import (
	"context"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// job plays a delegated background job of the backend (WP 2.12): it asks
// for a token without a user; on 409 or 403 it pauses, and it runs again
// when the backend reads connection.restored.
type job struct {
	e          *env
	owner      string
	paused     bool
	completed  int
	lastStatus string
}

func (j *job) run() {
	r := j.e.do(call{realm: "realm-a", caller: "app1-ingest"}, "POST", "/v1/tokens",
		map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user", "id": j.owner}})
	j.lastStatus = r.str("code")
	if r.Status == 200 {
		j.paused = false
		j.completed++ // the upload, with the access token
		return
	}
	j.paused = true
}

// T10. Access removed from the Google account: needs_reauth, event, job
// paused. T11. Re-authorization: the paused job completes exactly once;
// with a different account, external_account_mismatch.
//
// The e-mail of T10 is backend work (WP 2.14) and is not part of Arcanum.
func TestT10T11ReauthorizationResumesJob(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test",
		[]map[string]any{{"caller": "app1-ingest", "integrations": []string{"drive-file"}}})
	id := conn.str("id")
	be := &backend{e: e, realm: "realm-a", caller: "app1-backend"}
	if ev := be.waitEvent("connection.created"); ev["connection"].(map[string]any)["id"] != id {
		t.Fatalf("created event: %v", ev)
	}

	// T10: the user removes access at Google; the access token expires.
	e.mock.RemoveAccess("anna@gmail.test")
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, id)
	j := &job{e: e, owner: "user-anna"}
	j.run()
	if !j.paused || j.lastStatus != "reauth_required" {
		t.Fatalf("job not paused: %+v", j)
	}
	if e.mock.Stats().Refreshes != 1 {
		t.Fatalf("refreshes %d, want 1 (no retry on invalid_grant, R11)", e.mock.Stats().Refreshes)
	}
	ev := be.waitEvent("connection.needs_reauth")
	if ev["reason"] != "invalid_grant" || ev["connection"].(map[string]any)["status"] != "needs_reauth" {
		t.Fatalf("needs_reauth event: %v", ev)
	}
	// Further attempts do not call the provider again.
	j.run()
	if e.mock.Stats().Refreshes != 1 || j.lastStatus != "reauth_required" {
		t.Fatalf("retry reached the provider: %d", e.mock.Stats().Refreshes)
	}

	// T11: the user follows the link from the 409 and picks another account.
	anna := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api")}
	r := e.do(anna, "POST", "/v1/tokens", map[string]any{"integration": "drive-file", "return_url": returnA})
	if r.str("code") != "reauth_required" || r.str("authorize_url") == "" {
		t.Fatalf("409 for the user: %d %s", r.Status, r.Raw)
	}
	if u, _ := url.Parse(r.str("authorize_url")); u.Query().Get("login_hint") != "anna@gmail.test" {
		t.Error("re-authorization link should carry login_hint")
	}
	loc := e.consent(r.str("authorize_url"), "mallory@gmail.test", nil)
	if x := e.do(anna, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)}); x.str("code") != "external_account_mismatch" {
		t.Fatalf("other account: %d %s", x.Status, x.Raw)
	}
	if j.run(); !j.paused {
		t.Fatal("job ran after a mismatched re-authorization")
	}

	// Same account: restored; the backend reads the event and re-queues the job once.
	a := e.do(anna, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	loc = e.consent(a.str("authorize_url"), "anna@gmail.test", nil)
	if x := e.do(anna, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)}); x.Status != 200 || x.str("id") != id {
		t.Fatalf("restore: %d %s", x.Status, x.Raw)
	}
	be.waitEvent("connection.restored")
	if j.paused {
		j.run()
	}
	// Later polls bring no second restored event, so the job is not run again.
	time.Sleep(400 * time.Millisecond)
	for _, ev := range be.poll() {
		if ev["type"] == "connection.restored" {
			j.run()
		}
	}
	if j.completed != 1 || j.paused {
		t.Fatalf("job completed %d times, paused %v", j.completed, j.paused)
	}
}

// T15 with the fake Keycloak admin API. The real one is exercised by
// prototype/scripts/e2e-arcanum.sh (V13).
func TestT15UserStateSync(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	dels := []map[string]any{{"caller": "app1-ingest", "integrations": []string{"drive-file"}}}
	anna := e.connect("realm-a", "user-anna", "anna@gmail.test", dels)
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	be := &backend{e: e, realm: "realm-a", caller: "app1-backend"}
	be.waitEvent("connection.created")
	j := &job{e: e, owner: "user-anna"}
	sync := func(full bool) {
		t.Helper()
		if err := e.svc.Sync(ctx, full); err != nil {
			t.Fatal(err)
		}
	}

	// Disabled: suspended at the next one-minute check; no token for anyone.
	e.kc.set("realm-a", "user-anna", true, false)
	sync(false)
	if j.run(); j.lastStatus != "owner_suspended" {
		t.Fatalf("delegated job after disable: %s", j.lastStatus)
	}
	if r := e.tokenFor("realm-a", "user-anna"); r.str("code") != "owner_suspended" {
		t.Fatalf("user after disable: %d %s", r.Status, r.Raw)
	}
	ev := be.waitEvent("connection.suspended")
	if ev["connection"].(map[string]any)["id"] != anna.str("id") {
		t.Fatalf("suspended event: %v", ev)
	}
	if r := e.tokenFor("realm-a", "user-bob"); r.Status != 200 {
		t.Fatal("another user was affected")
	}

	// Re-enabled: restored to the previous state; the job completes.
	e.kc.set("realm-a", "user-anna", false, false)
	sync(false)
	be.waitEvent("connection.restored")
	if j.run(); j.completed != 1 {
		t.Fatalf("job after re-enable: %s", j.lastStatus)
	}

	// A connection in needs_reauth goes back to needs_reauth, not active.
	e.exec(`UPDATE connections SET status = 'needs_reauth' WHERE id = $1`, anna.str("id"))
	e.kc.set("realm-a", "user-anna", true, false)
	sync(false)
	e.kc.set("realm-a", "user-anna", false, false)
	sync(false)
	var status string
	_ = e.st.Pool().QueryRow(ctx, `SELECT status FROM connections WHERE id = $1`, anna.str("id")).Scan(&status)
	if status != "needs_reauth" {
		t.Fatalf("status after restore: %s", status)
	}
	e.exec(`UPDATE connections SET status = 'active' WHERE id = $1`, anna.str("id"))

	// Disabled then deleted: the suspended owner is read individually and revoked.
	e.kc.set("realm-a", "user-anna", true, false)
	sync(false)
	e.kc.set("realm-a", "user-anna", true, true)
	sync(false)
	ev = be.waitEvent("connection.revoked")
	if ev["reason"] != "user_deleted" || e.mock.Stats().Revocations != 1 {
		t.Fatalf("revoked event %v, provider revocations %d", ev, e.mock.Stats().Revocations)
	}
	if r := e.do(call{realm: "realm-a", caller: "app1-backend"}, "GET", "/v1/connections/"+anna.str("id"), nil); r.Status != 404 {
		t.Fatalf("revoked connection still readable: %d", r.Status)
	}
	if j.run(); j.lastStatus != "delegation_required" {
		t.Fatalf("job after revocation: %s", j.lastStatus)
	}

	// Deleted without disable: missed by the one-minute check, revoked by the hourly one.
	e.kc.set("realm-a", "user-bob", false, true)
	sync(false)
	if r := e.tokenFor("realm-a", "user-bob"); r.Status != 200 {
		t.Fatalf("bob revoked by the one-minute check: %d", r.Status)
	}
	sync(true)
	if r := e.tokenFor("realm-a", "user-bob"); r.str("code") != "connection_required" {
		t.Fatalf("bob after the hourly check: %d %s", r.Status, r.Raw)
	}

	// Suspended longer than suspension_max_days: revoked.
	e.connect("realm-a", "user-carl", "carl@gmail.test", nil)
	e.kc.set("realm-a", "user-carl", true, false)
	sync(false)
	e.exec(`UPDATE connections SET suspended_at = now() - interval '31 days' WHERE owner_id = 'user-carl'`)
	sync(false)
	audit, _ := e.st.Repo().AuditRows(ctx)
	if !slices.ContainsFunc(audit, func(a store.Audit) bool {
		return a.Action == "connection.revoke" && a.UserID == "user-carl" && a.Reason == "suspension_expired"
	}) {
		t.Fatal("suspension_max_days not applied")
	}
	disabled, full, _ := e.st.Repo().SyncTimes(ctx)
	if time.Since(disabled) > time.Minute || time.Since(full) > time.Minute {
		t.Fatalf("sync times not recorded: %s %s", disabled, full)
	}
	// Without its row (a truncated table), the next round records the times again.
	e.exec(`DELETE FROM keycloak_sync`)
	sync(false)
	if disabled, full, _ = e.st.Repo().SyncTimes(ctx); disabled.IsZero() || full.IsZero() {
		t.Fatalf("sync times not recorded without the row: %s %s", disabled, full)
	}
}

// DELETE /connections/{id} (section 6.6).
func TestRevokeEndpoint(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	path := "/v1/connections/" + conn.str("id")
	if r := e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-bob", "app1-api")}, "DELETE", path, nil); r.str("code") != "owner_mismatch" {
		t.Fatalf("other user: %d %s", r.Status, r.Raw)
	}
	if r := e.do(call{realm: "realm-a", caller: "app1-ingest"}, "DELETE", path, nil); r.Status != 401 {
		t.Fatalf("caller without may_revoke: %d %s", r.Status, r.Raw)
	}
	if r := e.do(call{realm: "realm-a", caller: "app2-backend"}, "DELETE", path, nil); r.Status != 404 {
		t.Fatalf("caller outside visibility: %d %s", r.Status, r.Raw)
	}
	if r := e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api")}, "DELETE", path, nil); r.Status != 204 {
		t.Fatalf("owner: %d %s", r.Status, r.Raw)
	}
	if e.mock.Stats().Revocations != 1 {
		t.Fatal("not revoked at the provider")
	}
	ev := (&backend{e: e, realm: "realm-a", caller: "app1-backend"}).waitEvent("connection.revoked")
	if ev["reason"] != "revoked_by_owner" {
		t.Fatalf("event: %v", ev)
	}
	if r := e.do(call{realm: "realm-a", caller: "app1-backend"}, "DELETE", path, nil); r.Status != 404 {
		t.Fatalf("repeat: %d", r.Status)
	}
}
