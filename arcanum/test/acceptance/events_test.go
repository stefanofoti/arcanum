package acceptance

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// T17, events part: a caller reads only the events of connections it can
// see (R8); a caller of another realm reads none; paging; cursor errors;
// retention.
func TestT17EventVisibility(t *testing.T) {
	e := newEnv(t)
	anna := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	// Application 2, on its own OAuth client.
	c2 := call{realm: "realm-a", caller: "app2-backend", user: e.userToken("realm-a", "user-anna", "app2-api")}
	a := e.do(c2, "POST", "/v1/connections/authorize", map[string]any{"integration": "app2-appdata",
		"return_url": "https://app2.realm-a.test/connections/result"})
	loc := e.consent(a.str("authorize_url"), "anna@gmail.test", nil)
	app2 := e.do(c2, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)})
	if app2.Status != 200 {
		t.Fatalf("app2 connection: %d %s", app2.Status, app2.Raw)
	}
	time.Sleep(400 * time.Millisecond) // past the settle time

	ids := func(r resp) []string {
		var out []string
		for _, ev := range r.Body["events"].([]any) {
			out = append(out, ev.(map[string]any)["connection"].(map[string]any)["id"].(string))
		}
		return out
	}
	r := e.events("realm-a", "app1-backend", "", 0)
	if got := ids(r); len(got) != 2 || got[0] != anna.str("id") || slices.Contains(got, app2.str("id")) {
		t.Fatalf("app1-backend sees %v", got)
	}
	if got := ids(e.events("realm-a", "app2-backend", "", 0)); !slices.Equal(got, []string{app2.str("id")}) {
		t.Fatalf("app2-backend sees %v", got)
	}
	if r := e.events("realm-b", "app1-backend", "", 0); r.Status != 401 || r.Body["events"] != nil {
		t.Fatalf("app1-backend of another realm: %d %s", r.Status, r.Raw)
	}

	// Paging with limit and cursor.
	p1 := e.events("realm-a", "app1-backend", "", 1)
	if len(ids(p1)) != 1 || p1.Body["has_more"] != true {
		t.Fatalf("page 1: %s", p1.Raw)
	}
	p2 := e.events("realm-a", "app1-backend", p1.str("next_cursor"), 1)
	if len(ids(p2)) != 1 || p2.Body["has_more"] != false || ids(p2)[0] == ids(p1)[0] {
		t.Fatalf("page 2: %s", p2.Raw)
	}
	p3 := e.events("realm-a", "app1-backend", p2.str("next_cursor"), 1)
	if len(ids(p3)) != 0 || p3.str("next_cursor") != p2.str("next_cursor") {
		t.Fatalf("page 3: %s", p3.Raw)
	}

	// Bad parameters.
	if r := e.events("realm-a", "app1-backend", "conn_x", 0); r.Status != 422 {
		t.Fatalf("bad cursor: %d", r.Status)
	}
	if r := e.events("realm-a", "app1-backend", "", 101); r.Status != 422 {
		t.Fatalf("limit 101: %d", r.Status)
	}

	// Retention: events older than 7 days are purged; a cursor before them expires.
	// Anna's and Bob's events (ids 1 and 2) are purged. A cursor at 1 has
	// missed event 2: 410. A cursor at 2 has missed nothing: 200.
	e.exec(`UPDATE events SET created_at = now() - interval '8 days' WHERE id <= 2`)
	if err := e.st.PurgeExpired(context.Background(), 7*24*time.Hour, 400*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if r := e.events("realm-a", "app1-backend", "evt_00000000000001", 0); r.Status != 410 || r.str("code") != "cursor_expired" {
		t.Fatalf("expired cursor: %d %s", r.Status, r.Raw)
	}
	if r := e.events("realm-a", "app1-backend", "evt_00000000000002", 0); r.Status != 200 {
		t.Fatalf("cursor at the purge boundary: %d %s", r.Status, r.Raw)
	}
	if got := ids(e.events("realm-a", "app1-backend", "", 0)); slices.Contains(got, anna.str("id")) {
		t.Fatalf("purged event still returned: %v", got)
	}
}

// Section 6.8, cursor rule: an event whose transaction commits after a
// later event is still delivered. Without the settle rule it is lost; with
// it, it is not. Transactions are limited to 2 s.
func TestEventCursorNeverSkipsLateCommit(t *testing.T) {
	for _, tc := range []struct {
		settle   time.Duration
		wantLate bool
	}{{0, false}, {3 * time.Second, true}} {
		t.Run(tc.settle.String(), func(t *testing.T) {
			e := newEnv(t)
			suppressRecording(t) // events of an invented type
			e.svc.EventSettle = tc.settle
			ctx := context.Background()
			insert := func(tx store.Repo, conn string) error {
				return tx.InsertEvent(ctx, "connection.test", conn, "google-app1",
					map[string]any{"type": "connection.test", "connection": map[string]any{"id": conn}})
			}
			late := make(chan error, 1)
			go func() {
				// Takes its id first, commits 1.5 s later.
				late <- e.st.InTx(ctx, func(tx store.Repo) error {
					if err := insert(tx, "late"); err != nil {
						return err
					}
					time.Sleep(1500 * time.Millisecond)
					return nil
				})
			}()
			time.Sleep(200 * time.Millisecond)
			if err := e.st.InTx(ctx, func(tx store.Repo) error { return insert(tx, "early") }); err != nil {
				t.Fatal(err)
			}

			be := &backend{e: e, realm: "realm-a", caller: "app1-backend"}
			var seen []string
			deadline := time.Now().Add(tc.settle + 3*time.Second)
			for time.Now().Before(deadline) {
				for _, ev := range be.poll() {
					seen = append(seen, ev["connection"].(map[string]any)["id"].(string))
				}
				time.Sleep(50 * time.Millisecond)
			}
			if err := <-late; err != nil {
				t.Fatal(err)
			}
			if got := slices.Contains(seen, "late"); got != tc.wantLate {
				t.Fatalf("settle %s: late event seen = %v (seen %v)", tc.settle, got, seen)
			}
			if tc.wantLate && !slices.Equal(seen, []string{"late", "early"}) {
				t.Fatalf("order: %v", seen)
			}
		})
	}
}
