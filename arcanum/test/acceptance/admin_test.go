package acceptance

import (
	"bytes"
	"context"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/admin"
)

// adminSocket serves the admin commands of the env's service on a socket and
// returns a runner for `arcanum admin ...`, with every output kept.
type adminRun struct {
	t      *testing.T
	socket string
	all    bytes.Buffer // every output, for the search for tokens
}

func (e *env) adminSocket() *adminRun {
	e.t.Helper()
	sock := filepath.Join(e.t.TempDir(), "run", "admin.sock")
	l, err := admin.Listen(sock)
	if err != nil {
		e.t.Fatal(err)
	}
	srv := &http.Server{Handler: admin.Handler(func() admin.Status { return admin.Status{Version: "test", ActiveMasterKey: 1, MasterKeys: []int{1}} }, e.svc)}
	go srv.Serve(l)
	e.t.Cleanup(func() { srv.Close() })
	return &adminRun{t: e.t, socket: sock}
}

// run executes a command as `arcanum admin` does and returns its output and error.
func (a *adminRun) run(args ...string) (string, error) {
	a.t.Helper()
	var out bytes.Buffer
	err := admin.RunCLI(context.Background(), append([]string{"-socket", a.socket}, args...), &out)
	a.all.Write(out.Bytes())
	if err != nil {
		a.all.WriteString(err.Error())
	}
	return out.String(), err
}

func (a *adminRun) must(args ...string) string {
	a.t.Helper()
	out, err := a.run(args...)
	if err != nil {
		a.t.Fatalf("arcanum admin %s: %v", strings.Join(args, " "), err)
	}
	return out
}

func (e *env) auditOf(prefix string) (rows []string) {
	rows2, _ := e.st.Repo().AuditRows(context.Background())
	for _, r := range rows2 {
		if strings.HasPrefix(r.Action, prefix) {
			rows = append(rows, r.Caller+"|"+r.Action+"|"+r.Outcome+"|"+r.Reason)
		}
	}
	return
}

// T18 (admin socket, in process): connections revoke; release pause --caller C,
// then resume; the audit rows with the actor; and no command's output holds a
// token. That the socket is not reachable from the network or from another
// container is checked in the prototype (scripts/t-admin.sh).
func TestT18AdminCommands(t *testing.T) {
	e := newEnv(t)
	e.svc.EventSettle = 0
	a := e.adminSocket()
	anna := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	released := e.tokenFor("realm-a", "user-anna").str("access_token") // a token the outputs must not carry
	if released == "" {
		t.Fatal("no token to search for")
	}

	// Read-only commands need no actor.
	if out := a.must("status"); !strings.Contains(out, "active master key v1") {
		t.Fatalf("status: %s", out)
	}
	if out := a.must("keys", "status"); !strings.Contains(out, "v1: 2 row(s)") || !strings.Contains(out, "nothing left") {
		t.Fatalf("keys status: %s", out)
	}
	if out := a.must("release", "status"); !strings.Contains(out, "no release pause") {
		t.Fatalf("release status: %s", out)
	}

	// Every command that changes something needs --actor and --reason.
	for _, args := range [][]string{
		{"release", "pause"}, {"release", "pause", "--actor", "ops"}, {"release", "resume", "--reason", "x"},
		{"connections", "revoke", anna.str("id")}, {"sync", "run"}, {"sync", "run", "--actor", "ops"},
	} {
		if _, err := a.run(args...); err == nil || !strings.Contains(err.Error(), "--actor and --reason") {
			t.Fatalf("%v: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"release", "pause", "--actor", "  ", "--reason", "x"}, {"release", "pause", "--actor", "ops", "--reason", strings.Repeat("x", 201)},
		{"release", "pause", "--actor", "ops\nroot", "--reason", "x"},
	} {
		if _, err := a.run(args...); err == nil || !strings.Contains(err.Error(), "invalid_request") {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if _, err := a.run("bogus"); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("unknown command: %v", err)
	}
	if n := len(e.auditOf("admin.")); n != 0 {
		t.Fatalf("refused commands wrote %d audit rows", n)
	}

	// release pause --caller app1-backend: that caller gets 503, nobody else.
	out := a.must("release", "pause", "--caller", "app1-backend", "--actor", "carol-ops", "--reason", "TICKET-7: caller looks compromised")
	if !strings.Contains(out, "release paused for caller app1-backend") || !strings.Contains(out, "paused: caller:app1-backend") || !strings.Contains(out, "carol-ops") {
		t.Fatalf("pause: %s", out)
	}
	var page bytes.Buffer
	_ = e.svc.Metrics().Write(&page)
	for _, want := range []string{`arcanum_release_paused{scope="caller:app1-backend"} 1`, `arcanum_release_paused{scope="instance"} 0`, `arcanum_release_paused{scope="caller:app2-backend"} 0`} {
		if !strings.Contains(page.String(), want) {
			t.Fatalf("the metrics page lacks %q", want)
		}
	}
	r := e.tokenFor("realm-a", "user-bob")
	if r.Status != 503 || r.str("code") != "release_paused" {
		t.Fatalf("paused caller: %d %s", r.Status, r.Raw)
	}
	// Everything else keeps working, for the paused caller too.
	if r := e.get(call{realm: "realm-a", caller: "app1-backend"}, "/v1/connections"); r.Status != 200 {
		t.Fatalf("GET /connections while paused: %d", r.Status)
	}
	if r := e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-bob", "app1-api")}, "POST", "/v1/connections/authorize",
		map[string]any{"integration": "drive-file", "return_url": returnA}); r.Status != 200 {
		t.Fatalf("authorize while paused: %d %s", r.Status, r.Raw)
	}
	// Another caller is not paused: app2-backend gets past the pause (it has no connection, so 409).
	if r := e.tokens(call{realm: "realm-a", caller: "app2-backend", user: e.userToken("realm-a", "user-bob", "app2-api")}, map[string]any{"integration": "app2-appdata"}); r.Status != 409 {
		t.Fatalf("another caller: %d %s", r.Status, r.Raw)
	}
	if out := a.must("release", "pause", "--caller", "app1-backend", "--actor", "dave", "--reason", "again"); !strings.Contains(out, "nothing changed") || !strings.Contains(out, "carol-ops") {
		t.Fatalf("second pause: %s", out)
	}
	if _, err := a.run("release", "pause", "--caller", "nobody", "--actor", "ops", "--reason", "x"); err == nil || !strings.Contains(err.Error(), "not configured") {
		t.Fatalf("unknown caller: %v", err)
	}

	// A resume with no caller clears the instance pause only: this one stays.
	if out := a.must("release", "resume", "--actor", "carol-ops", "--reason", "TICKET-7"); !strings.Contains(out, "nothing changed") || !strings.Contains(out, "paused: caller:app1-backend") {
		t.Fatalf("resume of the instance, with only a caller paused: %s", out)
	}
	if r := e.tokenFor("realm-a", "user-bob"); r.Status != 503 {
		t.Fatalf("a resume of the instance lifted a caller's pause: %d", r.Status)
	}
	if out := a.must("release", "resume", "--caller", "app1-backend", "--actor", "carol-ops", "--reason", "TICKET-7 closed"); !strings.Contains(out, "release resumed for caller app1-backend") || !strings.Contains(out, "no release pause") {
		t.Fatalf("resume: %s", out)
	}
	if r := e.tokenFor("realm-a", "user-bob"); r.Status != 200 {
		t.Fatalf("after resume: %d %s", r.Status, r.Raw)
	}

	// The whole instance, and a pause that outlives the process.
	a.must("release", "pause", "--actor", "carol-ops", "--reason", "restore drill")
	for _, cl := range []string{"app1-backend", "app2-backend", "app1-ingest"} {
		c := call{realm: "realm-a", caller: cl}
		if cl != "app1-ingest" {
			c.user = e.userToken("realm-a", "user-bob", map[string]string{"app1-backend": "app1-api", "app2-backend": "app2-api"}[cl])
		}
		body := map[string]any{"integration": map[string]string{"app1-backend": "drive-file", "app2-backend": "app2-appdata", "app1-ingest": "drive-file"}[cl],
			"owner": map[string]string{"type": "user", "id": "user-bob"}}
		if r := e.do(c, "POST", "/v1/tokens", body); r.Status != 503 || r.str("code") != "release_paused" {
			t.Fatalf("%s under an instance pause: %d %s", cl, r.Status, r.Raw)
		}
	}
	_, restarted := e.serviceWith(1, map[int]byte{1: 0xab})
	c := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-bob", "app1-api"), via: restarted}
	if r := e.tokens(c, nil); r.Status != 503 {
		t.Fatalf("a restarted process released a token under a pause: %d", r.Status)
	}
	a.must("release", "resume", "--actor", "carol-ops", "--reason", "drill over")
	if r := e.tokenFor("realm-a", "user-bob"); r.Status != 200 {
		t.Fatalf("after the instance resume: %d %s", r.Status, r.Raw)
	}

	// connections revoke: at the provider, with the event reason admin.
	if _, err := a.run("connections", "revoke", "conn_unknown", "--actor", "carol-ops", "--reason", "x"); err == nil || !strings.Contains(err.Error(), "connection_not_found") {
		t.Fatalf("unknown connection: %v", err)
	}
	if out := a.must("connections", "revoke", anna.str("id"), "--actor", "alice-ops", "--reason", "TICKET-9: user left, account kept"); !strings.Contains(out, "revoked at the provider and deleted") {
		t.Fatalf("revoke: %s", out)
	}
	if e.mock.Stats().Revocations != 1 {
		t.Fatalf("provider revocations %d", e.mock.Stats().Revocations)
	}
	ev := (&backend{e: e, realm: "realm-a", caller: "app1-backend"}).waitEvent("connection.revoked")
	if ev["reason"] != "admin" || ev["connection"].(map[string]any)["id"] != anna.str("id") {
		t.Fatalf("event: %v", ev)
	}
	if r := e.get(call{realm: "realm-a", caller: "app1-backend"}, "/v1/connections/"+anna.str("id")); r.Status != 404 {
		t.Fatalf("revoked connection still there: %d", r.Status)
	}

	// sync run: both checks, now; a disabled user is suspended by it.
	e.kc.set("realm-a", "user-bob", true, false)
	if out := a.must("sync", "run", "--actor", "carol-ops", "--reason", "TICKET-8"); !strings.Contains(out, "sync done") || !strings.Contains(out, "last per-owner check 20") {
		t.Fatalf("sync run: %s", out)
	}
	if r := e.tokenFor("realm-a", "user-bob"); r.str("code") != "owner_suspended" {
		t.Fatalf("after sync run: %d %s", r.Status, r.Raw)
	}

	// The audit log: one row per command that changed something, with the actor
	// and the reason; the connection revocation also has its own row.
	rows := strings.Join(e.auditOf("admin."), "\n")
	for _, want := range []string{
		"admin:carol-ops|admin.release.pause|success|TICKET-7: caller looks compromised [caller:app1-backend]",
		"admin:dave|admin.release.pause|unchanged|again [caller:app1-backend]",
		"admin:carol-ops|admin.release.resume|unchanged|TICKET-7 [instance]",
		"admin:carol-ops|admin.release.resume|success|TICKET-7 closed [caller:app1-backend]",
		"admin:carol-ops|admin.release.pause|success|restore drill [instance]",
		"admin:alice-ops|admin.connections.revoke|success|TICKET-9: user left, account kept",
		"admin:carol-ops|admin.connections.revoke|denied|x",
		"admin:carol-ops|admin.sync.run|success|TICKET-8",
	} {
		if !strings.Contains(rows, want) {
			t.Errorf("no audit row %q in:\n%s", want, rows)
		}
	}
	if rev := e.auditOf("connection.revoke"); len(rev) != 1 || rev[0] != "admin:alice-ops|connection.revoke|success|admin" {
		t.Fatalf("the revocation's own row: %v", rev)
	}
	denied := 0
	for _, r := range e.auditOf("token.release") {
		if strings.HasSuffix(r, "|denied|release_paused") {
			denied++
		}
	}
	if denied < 4 {
		t.Fatalf("%d token refusals for release_paused in the audit log", denied)
	}

	// The search of T18: no output holds a token.
	all := a.all.String()
	if len(all) < 500 {
		t.Fatalf("only %d bytes of output to search", len(all))
	}
	for _, bad := range []string{released, "mock-rt-", "mock-code-", "mock-at-", "access_token", "refresh_token", "1//"} {
		if bad != "" && strings.Contains(all, bad) {
			t.Fatalf("an admin output holds %q", bad)
		}
	}
	_ = time.Second
}

// A pause set by another process is seen within a second (the pause is read
// from the database, not only from this process's memory).
func TestPauseSeenAcrossProcesses(t *testing.T) {
	e := newEnv(t)
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	other, _ := e.serviceWith(1, map[int]byte{1: 0xab})
	if r := e.tokenFor("realm-a", "user-anna"); r.Status != 200 {
		t.Fatal("setup")
	}
	if _, err := other.PauseRelease(context.Background(), "", "ops", "from another process"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if r := e.tokenFor("realm-a", "user-anna"); r.Status == 503 {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("the pause was not seen")
}
