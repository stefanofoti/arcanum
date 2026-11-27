package acceptance

import (
	"context"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/config"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

var eventID = regexp.MustCompile(`^evt_[0-9A-F]{14}$`)

// checkEvent verifies the document of section 6.8 and returns the connection part.
func checkEvent(t *testing.T, ev map[string]any, typ string, reason string) map[string]any {
	t.Helper()
	want := 4
	if reason != "" {
		want = 5
	}
	id, _ := ev["id"].(string)
	if len(ev) != want || !eventID.MatchString(id) || ev["type"] != typ {
		t.Fatalf("event %v: want %s with %d fields", ev, typ, want)
	}
	if ts, _ := ev["occurred_at"].(string); ts == "" {
		t.Fatalf("no occurred_at: %v", ev)
	} else if at, err := time.Parse(time.RFC3339, ts); err != nil || time.Since(at) > time.Minute {
		t.Fatalf("occurred_at %q: %v", ts, err)
	}
	if reason != "" && ev["reason"] != reason {
		t.Fatalf("reason %v, want %s", ev["reason"], reason)
	}
	cn, _ := ev["connection"].(map[string]any)
	owner, _ := cn["owner"].(map[string]any)
	if len(cn) != 5 || cn["id"] == "" || cn["oauth_client"] != "google-app1" || owner["type"] != "user" || owner["id"] == "" {
		t.Fatalf("connection part: %v", cn)
	}
	if _, ok := cn["integrations"].([]any); !ok {
		t.Fatalf("integrations is not a list: %v", cn)
	}
	return cn
}

// The six event types of section 6.8 that exist before the admin commands:
// each document has the exact shape, a reason where the table gives one, and
// ids that increase.
func TestEventDocuments(t *testing.T) {
	e := newEnv(t)
	e.cfg.Integrations = append(e.cfg.Integrations, config.Integration{ID: "drive-readonly", OAuthClient: "google-app1", Scopes: []string{scopeReadonly}, OwnerTypes: []string{"user"}})
	e.cfg.Callers[0].Integrations = append(e.cfg.Callers[0].Integrations, "drive-readonly")
	e.svc.EventSettle = 0
	be := &backend{e: e, realm: "realm-a", caller: "app1-backend"}

	// created, then scopes_changed by an incremental consent.
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	a := e.do(anna(e), "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-readonly", "return_url": returnA})
	e.do(anna(e), "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, e.consent(a.str("authorize_url"), "anna@gmail.test", nil))})
	// needs_reauth: the user removed access at the provider.
	e.mock.RemoveAccess("anna@gmail.test")
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, conn.str("id"))
	e.tokens(anna(e), nil)
	// revoked by a caller with may_revoke, without a user JWT.
	if r := e.do(call{realm: "realm-a", caller: "app1-backend"}, "DELETE", "/v1/connections/"+conn.str("id"), nil); r.Status != 204 {
		t.Fatalf("revoke: %d %s", r.Status, r.Raw)
	}

	evs := be.poll()
	var types []string
	for _, ev := range evs {
		types = append(types, ev["type"].(string))
	}
	if !slices.Equal(types, []string{"connection.created", "connection.scopes_changed", "connection.needs_reauth", "connection.revoked"}) {
		t.Fatalf("event types in order: %v", types)
	}
	checkEvent(t, evs[0], "connection.created", "")
	if cn := checkEvent(t, evs[1], "connection.scopes_changed", ""); len(cn["integrations"].([]any)) != 2 {
		t.Fatalf("integrations after the incremental consent: %v", cn)
	}
	if cn := checkEvent(t, evs[2], "connection.needs_reauth", "invalid_grant"); cn["status"] != "needs_reauth" {
		t.Fatalf("status in needs_reauth: %v", cn)
	}
	if cn := checkEvent(t, evs[3], "connection.revoked", "revoked_by_caller"); cn["status"] != "revoked" || cn["id"] != conn.str("id") {
		t.Fatalf("revoked: %v", cn)
	}
	for i := 1; i < len(evs); i++ {
		if evs[i]["id"].(string) <= evs[i-1]["id"].(string) {
			t.Fatalf("ids do not increase: %v %v", evs[i-1]["id"], evs[i]["id"])
		}
	}
	// The events of a deleted connection stay readable by the caller that saw
	// it, and stay hidden from one that did not.
	if got := e.events("realm-a", "app2-backend", "", 0); len(got.Body["events"].([]any)) != 0 {
		t.Fatalf("app2 reads app1's events: %s", got.Raw)
	}
}

// The settle rule with its real value: an event committed less than 5
// seconds ago is not returned.
func TestEventSettleDefault(t *testing.T) {
	e := newEnv(t)
	e.svc.EventSettle = service.EventSettle
	if e.svc.EventSettle != 5*time.Second {
		t.Fatalf("settle time %v", e.svc.EventSettle)
	}
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	count := func() int { return len(e.events("realm-a", "app1-backend", "", 0).Body["events"].([]any)) }
	if n := count(); n != 0 {
		t.Fatalf("a fresh event is returned: %d", n)
	}
	e.exec(`UPDATE events SET created_at = clock_timestamp() - interval '4 seconds'`)
	if n := count(); n != 0 {
		t.Fatalf("an event of 4 seconds is returned: %d", n)
	}
	e.exec(`UPDATE events SET created_at = clock_timestamp() - interval '6 seconds'`)
	if n := count(); n != 1 {
		t.Fatalf("an event of 6 seconds is not returned: %d", n)
	}
}

// Parameters and cursors (section 6.8).
func TestEventParameters(t *testing.T) {
	e := newEnv(t)
	suppressRecording(t) // events of an invented type
	e.svc.EventSettle = 0
	call := call{realm: "realm-a", caller: "app1-backend"}
	// Nothing at all: next_cursor is null.
	r := e.events("realm-a", "app1-backend", "", 0)
	if r.Status != 200 || r.Body["next_cursor"] != nil || r.Body["has_more"] != false || r.Body["events"] == nil || len(r.Body["events"].([]any)) != 0 {
		t.Fatalf("empty: %s", r.Raw)
	}
	// Refused: not an event id, limit out of range, explicit zero included.
	for _, after := range []string{"conn_x", "evt_", "evt_0", "EVT_01", "evt_zz", "evt_-1", "1", "evt_00000000000001 "} {
		if r := e.events("realm-a", "app1-backend", after, 0); r.Status != 422 || r.str("code") != "invalid_request" {
			t.Fatalf("after=%q: %d %s", after, r.Status, r.Raw)
		}
	}
	for _, limit := range []string{"0", "-1", "101", "abc", "1.5"} {
		if r := e.do(call, "GET", "/v1/events?limit="+limit, nil); r.Status != 422 {
			t.Fatalf("limit=%s: %d %s", limit, r.Status, r.Raw)
		}
	}
	if r := e.do(call, "GET", "/v1/events?limit=100", nil); r.Status != 200 {
		t.Fatalf("limit=100: %d", r.Status)
	}
	// A cursor beyond the last event: nothing, and the cursor comes back.
	if r := e.events("realm-a", "app1-backend", "evt_FFFFFFFFFFFFFF", 0); r.Status != 200 || r.str("next_cursor") != "evt_FFFFFFFFFFFFFF" {
		t.Fatalf("future cursor: %d %s", r.Status, r.Raw)
	}

	// 150 events: the default page is 100 and has_more says so; the next page
	// has the other 50; ids are walked once each.
	e.exec(`INSERT INTO events (type, connection_id, oauth_client, payload)
		SELECT 'connection.test', 'conn_' || g, 'google-app1', '{"type":"connection.test","connection":{"id":"x"}}' FROM generate_series(1, 150) g`)
	p1 := e.do(call, "GET", "/v1/events", nil)
	if n := len(p1.Body["events"].([]any)); n != 100 || p1.Body["has_more"] != true {
		t.Fatalf("default page: %d events, has_more %v", n, p1.Body["has_more"])
	}
	p2 := e.events("realm-a", "app1-backend", p1.str("next_cursor"), 0)
	if n := len(p2.Body["events"].([]any)); n != 50 || p2.Body["has_more"] != false {
		t.Fatalf("second page: %d events, has_more %v", n, p2.Body["has_more"])
	}
	last := p2.Body["events"].([]any)
	if p2.str("next_cursor") != last[len(last)-1].(map[string]any)["id"] {
		t.Fatal("next_cursor is not the id of the last event returned")
	}
}

// Retention (OP5): events of 6 days stay, the purge never lowers its mark, and
// a reader that starts without a cursor is never refused.
func TestEventRetention(t *testing.T) {
	e := newEnv(t)
	suppressRecording(t) // events of an invented type
	e.svc.EventSettle = 0
	ctx := context.Background()
	e.exec(`INSERT INTO events (type, connection_id, oauth_client, payload, created_at) VALUES
		('connection.test', 'a', 'google-app1', '{"type":"connection.test","connection":{"id":"a"}}', now() - interval '8 days'),
		('connection.test', 'b', 'google-app1', '{"type":"connection.test","connection":{"id":"b"}}', now() - interval '6 days'),
		('connection.test', 'c', 'google-app1', '{"type":"connection.test","connection":{"id":"c"}}', now())`)
	if err := e.st.PurgeExpired(ctx, 7*24*time.Hour, 400*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	r := e.events("realm-a", "app1-backend", "", 0)
	var conns []string
	for _, ev := range r.Body["events"].([]any) {
		conns = append(conns, ev.(map[string]any)["connection"].(map[string]any)["id"].(string))
	}
	if !slices.Equal(conns, []string{"b", "c"}) {
		t.Fatalf("after the purge: %v", conns)
	}
	mark := func() int64 { n, _ := e.st.Repo().EventsPurgedThrough(ctx); return n }
	first := mark()
	if first != 1 {
		t.Fatalf("purge mark %d, want 1", first)
	}
	// A second purge with nothing old keeps the mark; so does one after all are gone.
	_ = e.st.PurgeExpired(ctx, 7*24*time.Hour, 400*24*time.Hour)
	e.exec(`DELETE FROM events`)
	_ = e.st.PurgeExpired(ctx, 7*24*time.Hour, 400*24*time.Hour)
	if mark() != first {
		t.Fatalf("the mark moved to %d", mark())
	}
	if r := e.events("realm-a", "app1-backend", "", 0); r.Status != 200 {
		t.Fatalf("no cursor after the purge: %d %s", r.Status, r.Raw)
	}
	if r := e.events("realm-a", "app1-backend", "evt_00000000000001", 0); r.Status != 200 {
		t.Fatalf("cursor at the mark: %d", r.Status)
	}
	if !strings.HasPrefix(service.FormatEventID(1), "evt_") {
		t.Fatal("id format")
	}
}
