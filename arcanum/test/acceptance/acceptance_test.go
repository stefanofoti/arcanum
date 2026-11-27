package acceptance

import (
	"bytes"
	"context"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/providermock"
	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// T7. Separate consent: the connection asks for the integration's scopes
// with forced consent, offline access and PKCE; the response reports the
// granted scopes. (The login half of T7, no external scope at login, is
// Keycloak and oauth2-proxy configuration: scope "openid email profile".)
func TestT7SeparateConsent(t *testing.T) {
	e := newEnv(t)
	c := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api")}
	a := e.do(c, "POST", "/v1/connections/authorize", map[string]any{
		"integration": "drive-file", "owner": map[string]string{"type": "user"}, "return_url": returnA})
	if a.Status != 200 {
		t.Fatalf("authorize: %d %s", a.Status, a.Raw)
	}
	u, _ := url.Parse(a.str("authorize_url"))
	q := u.Query()
	for k, want := range map[string]string{"prompt": "consent", "access_type": "offline", "code_challenge_method": "S256",
		"redirect_uri": callbackURL, "client_id": "google-app1", "include_granted_scopes": "true"} {
		if q.Get(k) != want {
			t.Errorf("authorize URL %s = %q, want %q", k, q.Get(k), want)
		}
	}
	if !slices.Contains(strings.Fields(q.Get("scope")), scopeDrive) {
		t.Errorf("scope %q does not request %s", q.Get("scope"), scopeDrive)
	}

	loc := e.consent(a.str("authorize_url"), "anna@gmail.test", nil)
	if !strings.HasPrefix(loc, returnA+"?completion=cmp_") {
		t.Fatalf("callback redirect: %s", loc)
	}
	r := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)})
	if r.Status != 200 {
		t.Fatalf("complete: %d %s", r.Status, r.Raw)
	}
	if scopes, _ := r.Body["granted_scopes"].([]any); !slices.Contains(scopes, any(scopeDrive)) {
		t.Errorf("granted_scopes %v", r.Body["granted_scopes"])
	}
	if r.Body["status"] != "active" {
		t.Errorf("status %v", r.Body["status"])
	}
	ints, _ := r.Body["integrations"].([]any)
	if len(ints) != 1 || ints[0].(map[string]any)["satisfied"] != true {
		t.Errorf("integrations %v", r.Body["integrations"])
	}
	ext := r.Body["external_account"].(map[string]any)
	if ext["email"] != "anna@gmail.test" || ext["sub"] != providermock.Sub("anna@gmail.test") {
		t.Errorf("external_account %v", ext)
	}
	ev, _ := e.st.Repo().EventTypes(context.Background(), r.str("id"))
	if !slices.Equal(ev, []string{"connection.created"}) {
		t.Errorf("events %v", ev)
	}

	// Partial consent: 200, integration not satisfied.
	c2 := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-ben", "app1-api")}
	a2 := e.do(c2, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	loc2 := e.consent(a2.str("authorize_url"), "ben@gmail.test", url.Values{"mock_grant_only": {"openid email"}})
	r2 := e.do(c2, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc2)})
	if r2.Status != 200 || r2.Body["integrations"].([]any)[0].(map[string]any)["satisfied"] != false {
		t.Fatalf("partial consent: %d %s", r2.Status, r2.Raw)
	}
	if tr := e.tokenFor("realm-a", "user-ben"); tr.str("code") != "insufficient_scope" {
		t.Errorf("token with partial consent: %d %s", tr.Status, tr.Raw)
	}

	// Denied consent: the callback reports it; there is nothing to complete.
	a3 := e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	loc3 := e.consent(a3.str("authorize_url"), "anna@gmail.test", url.Values{"mock_decision": {"deny"}})
	if loc3 != returnA+"?code=consent_denied&status=error" {
		t.Errorf("denied consent redirect: %s", loc3)
	}
}

// T8. Expired access token: POST /tokens returns a new one. A valid cached
// token is returned without calling the provider.
func TestT8ExpiredAccessToken(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)

	first := e.tokenFor("realm-a", "user-anna")
	if first.Status != 200 || e.mock.Stats().Refreshes != 0 {
		t.Fatalf("cached token: %d %s, refreshes %d", first.Status, first.Raw, e.mock.Stats().Refreshes)
	}
	if !e.mock.AccessTokenValid(first.str("access_token")) {
		t.Fatal("released token is not one the provider issued")
	}

	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, conn.str("id"))
	second := e.tokenFor("realm-a", "user-anna")
	if second.Status != 200 {
		t.Fatalf("after expiry: %d %s", second.Status, second.Raw)
	}
	if second.str("access_token") == first.str("access_token") || e.mock.Stats().Refreshes != 1 {
		t.Fatalf("expected a refreshed token; refreshes %d", e.mock.Stats().Refreshes)
	}
	exp, _ := time.Parse(time.RFC3339, second.str("expires_at"))
	if time.Until(exp) < 50*time.Minute {
		t.Errorf("expires_at %s too soon", exp)
	}

	// min_ttl_seconds above the remaining life forces a refresh.
	e.exec(`UPDATE connections SET access_token_expires_at = now() + interval '10 minutes' WHERE id = $1`, conn.str("id"))
	third := e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api")},
		"POST", "/v1/tokens", map[string]any{"integration": "drive-file", "min_ttl_seconds": 1200})
	if third.Status != 200 || e.mock.Stats().Refreshes != 2 {
		t.Fatalf("min_ttl: %d %s refreshes %d", third.Status, third.Raw, e.mock.Stats().Refreshes)
	}

	// Rotated refresh token (as Microsoft): stored with a new data key and used next time.
	e.mock.Configure(providermock.Settings{RotateRefresh: true})
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, conn.str("id"))
	if r := e.tokenFor("realm-a", "user-anna"); r.Status != 200 {
		t.Fatalf("rotated refresh: %d %s", r.Status, r.Raw)
	}
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, conn.str("id"))
	if r := e.tokenFor("realm-a", "user-anna"); r.Status != 200 {
		t.Fatalf("refresh with the rotated token: %d %s", r.Status, r.Raw)
	}
}

// T9. Fifty parallel requests on one expired connection, provider answering
// in 5 seconds: one provider call; at most two database connections in use;
// no transaction open during the provider call.
func TestT9ParallelRefresh(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute' WHERE id = $1`, conn.str("id"))

	var acquired int32 = -1
	var openTx int64 = -1
	e.mock.Configure(providermock.Settings{DelayMS: 5000})
	e.mock.BeforeRefreshResponse = func() {
		// Runs while Arcanum waits for the provider.
		acquired = e.st.Pool().Stat().AcquiredConns()
		_ = e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM pg_stat_activity
			WHERE datname = current_database() AND pid <> pg_backend_pid()
			  AND (state LIKE 'idle in transaction%' OR backend_xid IS NOT NULL)`).Scan(&openTx)
	}

	const n = 50
	results := make([]resp, n)
	var wg sync.WaitGroup
	start := time.Now()
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			results[i] = e.tokenFor("realm-a", "user-anna")
		}()
	}
	wg.Wait()
	elapsed := time.Since(start)

	if got := e.mock.Stats().Refreshes; got != 1 {
		t.Fatalf("provider refresh calls: %d, want 1", got)
	}
	tok := results[0].str("access_token")
	for i, r := range results {
		if r.Status != 200 || r.str("access_token") != tok {
			t.Fatalf("request %d: %d %s", i, r.Status, r.Raw)
		}
	}
	// Read before the probe query acquires its own connection.
	if acquired > 2 {
		t.Errorf("database connections in use during the provider call: %d", acquired)
	}
	if openTx != 0 {
		t.Errorf("transactions open during the provider call: %d", openTx)
	}
	if elapsed > 8*time.Second {
		t.Errorf("took %s", elapsed)
	}
	t.Logf("50 requests in %s; pool connections in use during provider call: %d; open transactions: %d",
		elapsed.Round(time.Millisecond), acquired, openTx)
}

// T13. A service token or a user JWT issued by another realm; a database
// dump without the master key; the database read with another master key.
func TestT13OtherRealmAndDump(t *testing.T) {
	e := newEnv(t)
	connA := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	tok := e.tokenFor("realm-a", "user-anna").str("access_token")
	path := "/v1/connections/" + connA.str("id")

	// The caller of the instance's own realm reads the connection.
	if r := e.do(call{realm: "realm-a", caller: "app1-backend"}, "GET", path, nil); r.Status != 200 {
		t.Fatalf("own realm read: %d %s", r.Status, r.Raw)
	}
	// The same caller id in another realm of the same Keycloak: its service
	// token is refused, whatever it asks for (R25).
	r := e.do(call{realm: "realm-b", caller: "app1-backend"}, "GET", path, nil)
	if r.Status != 401 || r.str("code") != "invalid_service_token" {
		t.Fatalf("service token of another realm: %d %s", r.Status, r.Raw)
	}
	// A token signed by the other realm that claims this realm's issuer.
	forged := e.sign("realm-b", map[string]any{"iss": "https://kc.test/realms/realm-a", "aud": []string{"arcanum"},
		"azp": "app1-backend", "sub": "service-account-app1-backend"})
	req := httptest.NewRequest("GET", "http://arcanum:8443"+path, nil)
	req.Header.Set("Authorization", "Bearer "+forged)
	rec := httptest.NewRecorder()
	e.callers.ServeHTTP(rec, req)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "invalid_service_token") {
		t.Fatalf("forged issuer: %d %s", rec.Code, rec.Body.String())
	}
	// No service token at all: the network is not a proof (R24).
	req = httptest.NewRequest("GET", "http://arcanum:8443"+path, nil)
	rec = httptest.NewRecorder()
	e.callers.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("no service token: %d", rec.Code)
	}
	// A user JWT of another realm, presented by a caller of this one.
	r = e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-b", "user-anna", "app1-api")},
		"POST", "/v1/tokens", map[string]any{"integration": "drive-file"})
	if r.Status != 401 || r.str("code") != "invalid_user_token" {
		t.Fatalf("user JWT of another realm: %d %s", r.Status, r.Raw)
	}
	// A caller of another application (another OAuth client) cannot see it (R8).
	if r := e.do(call{realm: "realm-a", caller: "app2-backend"}, "GET", path, nil); r.Status != 404 {
		t.Fatalf("other application's read: %d %s", r.Status, r.Raw)
	}

	// Dump: no token is readable without the master key.
	var dump bytes.Buffer
	rows, err := e.st.Pool().Query(context.Background(), `SELECT row_to_json(c)::text FROM connections c
		UNION ALL SELECT row_to_json(s)::text FROM oauth_states s`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var s string
		_ = rows.Scan(&s)
		dump.WriteString(s)
	}
	rows.Close()
	for _, needle := range []string{tok, "mock-at-", "mock-rt-", "mock-code-"} {
		if strings.Contains(dump.String(), needle) {
			t.Fatalf("dump contains %q", needle)
		}
	}
	// The encrypted column is hex-encoded bytea in JSON: check the decoded bytes too.
	var rt, dk []byte
	var ver int
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT refresh_token, data_key, master_key_version FROM connections WHERE id = $1`,
		connA.str("id")).Scan(&rt, &dk, &ver)
	if bytes.Contains(rt, []byte("mock-rt-")) {
		t.Fatal("refresh token stored in clear")
	}
	other, _ := crypto.NewKeyring(1, map[int][]byte{1: bytes.Repeat([]byte{7}, 32)})
	if _, err := other.UnwrapDataKey(crypto.RowRef{ID: connA.str("id")}, ver, dk); err == nil {
		t.Fatal("data key unwrapped with another master key")
	}

	// The same database behind an Arcanum with another master key, as after
	// a restore on the wrong instance: no token is released (decision 42).
	r = e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api"), via: e.otherInstance()},
		"POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}})
	if r.Status == 200 || r.str("access_token") != "" || bytes.Contains(r.Raw, []byte(tok)) {
		t.Fatalf("token released with another master key: %d %s", r.Status, r.Raw)
	}
}

// T14. User A starts a consent and sends the link to user B, who completes
// it signed in as B; the same with B not signed in.
func TestT14ForwardedConsentLink(t *testing.T) {
	e := newEnv(t)
	anna := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api")}
	bob := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-bob", "app1-api")}
	noUser := call{realm: "realm-a", caller: "app1-backend"}

	a := e.do(anna, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	// Bob opens Anna's link and consents with his Google account.
	loc := e.consent(a.str("authorize_url"), "bob@gmail.test", nil)
	completion := completionOf(t, loc)

	// Bob is not signed in: the backend has no user JWT.
	if r := e.do(noUser, "POST", "/v1/connections/complete", map[string]string{"completion": completion}); r.Status != 401 || r.str("code") != "invalid_user_token" {
		t.Fatalf("complete without user: %d %s", r.Status, r.Raw)
	}
	// Bob signed in as himself.
	r := e.do(bob, "POST", "/v1/connections/complete", map[string]string{"completion": completion})
	if r.Status != 403 || r.str("code") != "owner_mismatch" {
		t.Fatalf("complete as another user: %d %s", r.Status, r.Raw)
	}
	if n := e.mock.Stats().CodeExchanges; n != 0 {
		t.Fatalf("provider code exchanged %d times", n)
	}
	var count int
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM connections`).Scan(&count)
	if count != 0 {
		t.Fatalf("%d connections created", count)
	}
	audit, _ := e.st.Repo().AuditRows(context.Background())
	if !slices.ContainsFunc(audit, func(a store.Audit) bool {
		return a.Action == "connection.complete" && a.Reason == "owner_mismatch" && a.UserID == "user-bob"
	}) {
		t.Fatalf("no audit row for owner_mismatch: %+v", audit)
	}
	// The code was discarded: Anna cannot complete it any more either.
	if r := e.do(anna, "POST", "/v1/connections/complete", map[string]string{"completion": completion}); r.str("code") != "invalid_completion" {
		t.Fatalf("complete after mismatch: %d %s", r.Status, r.Raw)
	}
	var code []byte
	_ = e.st.Pool().QueryRow(context.Background(), `SELECT provider_code FROM oauth_states`).Scan(&code)
	if code != nil {
		t.Fatal("provider code kept after owner_mismatch")
	}
}

// Completion codes are single use; a repeat by the same user returns the
// same connection (section 6.1).
func TestCompletionIdempotentAndSingleUse(t *testing.T) {
	e := newEnv(t)
	anna := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api")}
	a := e.do(anna, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA})
	completion := completionOf(t, e.consent(a.str("authorize_url"), "anna@gmail.test", nil))

	first := e.do(anna, "POST", "/v1/connections/complete", map[string]string{"completion": completion})
	again := e.do(anna, "POST", "/v1/connections/complete", map[string]string{"completion": completion})
	if first.Status != 200 || again.Status != 200 || first.str("id") != again.str("id") {
		t.Fatalf("repeat: %d %d", first.Status, again.Status)
	}
	if e.mock.Stats().CodeExchanges != 1 {
		t.Fatalf("code exchanged %d times", e.mock.Stats().CodeExchanges)
	}
	// Another caller cannot use the code.
	other := call{realm: "realm-a", caller: "app2-backend", user: e.userToken("realm-a", "user-anna", "app2-api")}
	if r := e.do(other, "POST", "/v1/connections/complete", map[string]string{"completion": completion}); r.str("code") != "invalid_completion" {
		t.Fatalf("other caller: %d %s", r.Status, r.Raw)
	}
	// The callback cannot be replayed.
	if r := e.do(anna, "POST", "/v1/connections/complete", map[string]string{"completion": "cmp_invented"}); r.str("code") != "invalid_completion" {
		t.Fatalf("invented code: %s", r.Raw)
	}
}

// R12: POST /tokens reuses a pending state instead of creating one per 409.
func TestPendingStateReuse(t *testing.T) {
	e := newEnv(t)
	c := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api")}
	body := map[string]any{"integration": "drive-file", "return_url": returnA}
	r1 := e.do(c, "POST", "/v1/tokens", body)
	r2 := e.do(c, "POST", "/v1/tokens", body)
	if r1.Status != 409 || r1.str("code") != "connection_required" || r1.str("authorize_url") == "" {
		t.Fatalf("first: %d %s", r1.Status, r1.Raw)
	}
	if r1.str("authorize_url") != r2.str("authorize_url") {
		t.Fatal("pending state not reused")
	}
	// The reused URL completes a connection.
	loc := e.consent(r1.str("authorize_url"), "anna@gmail.test", nil)
	if r := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)}); r.Status != 200 {
		t.Fatalf("complete: %d %s", r.Status, r.Raw)
	}
	if r := e.do(c, "POST", "/v1/tokens", body); r.Status != 200 {
		t.Fatalf("token: %d %s", r.Status, r.Raw)
	}
}

// T12. Job without delegation; JWT of another user; JWT with act: 403 in
// every case, with an audit row. Also: delegations requested in authorize
// are applied at completion (R3), and authorize refuses delegations outside
// may_delegate_to and inexact return URLs.
func TestT12Refusals(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test",
		[]map[string]any{{"caller": "app1-ingest", "integrations": []string{"drive-file"}}})
	if d := conn.Body["delegations"].([]any); len(d) != 1 {
		t.Fatalf("delegations: %v", conn.Body["delegations"])
	}
	job := call{realm: "realm-a", caller: "app1-ingest"}
	r := e.do(job, "POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user", "id": "user-anna"}})
	if r.Status != 200 {
		t.Fatalf("delegated job: %d %s", r.Status, r.Raw)
	}
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	r = e.do(job, "POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user", "id": "user-bob"}})
	if r.Status != 403 || r.str("code") != "delegation_required" {
		t.Fatalf("job without delegation: %d %s", r.Status, r.Raw)
	}
	other := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-bob", "app1-api")}
	r = e.do(other, "POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user", "id": "user-anna"}})
	if r.Status != 403 || r.str("code") != "owner_mismatch" {
		t.Fatalf("JWT of another user: %d %s", r.Status, r.Raw)
	}
	act := e.sign("realm-a", map[string]any{"aud": "app1-api", "sub": "user-anna", "act": map[string]string{"sub": "operator"}})
	r = e.do(call{realm: "realm-a", caller: "app1-backend", user: act}, "POST", "/v1/tokens", map[string]any{"integration": "drive-file"})
	if r.Status != 403 || r.str("code") != "impersonation_not_allowed" {
		t.Fatalf("JWT with act: %d %s", r.Status, r.Raw)
	}
	// Delegation to a caller outside may_delegate_to.
	c := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-carl", "app1-api")}
	r = e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA,
		"delegations": []map[string]any{{"caller": "app2-backend", "integrations": []string{"app2-appdata"}}}})
	if r.Status != 403 || r.str("code") != "delegation_not_allowed" {
		t.Fatalf("delegation outside may_delegate_to: %d %s", r.Status, r.Raw)
	}
	// Return URL not exactly equal.
	r = e.do(c, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "return_url": returnA + "/x"})
	if r.Status != 403 || r.str("code") != "return_url_not_allowed" {
		t.Fatalf("return URL prefix: %d %s", r.Status, r.Raw)
	}
	audit, _ := e.st.Repo().AuditRows(context.Background())
	var denied []string
	for _, a := range audit {
		if a.Action == "token.release" && a.Outcome == "denied" {
			denied = append(denied, a.Reason)
		}
	}
	for _, want := range []string{"delegation_required", "owner_mismatch", "impersonation_not_allowed"} {
		if !slices.Contains(denied, want) {
			t.Fatalf("no audit row for %s: %v", want, denied)
		}
	}
}

// T12, removed-user case (decision 53, OP7): anna leaves application 1 but
// stays in application 2. Each application has its own OAuth client, so her
// connection on application 1 is that application's alone: its backend finds
// it in the orphan check and revokes it with may_revoke and no user JWT. The
// delegated job then gets no token; application 2 is untouched.
func TestT12RemovedFromOneApplication(t *testing.T) {
	e := newEnv(t)
	app1 := e.connect("realm-a", "user-anna", "anna@gmail.test",
		[]map[string]any{{"caller": "app1-ingest", "integrations": []string{"drive-file"}}})
	// Her connection on application 2, its own consent on google-app2.
	u2 := e.userToken("realm-a", "user-anna", "app2-api")
	b2 := call{realm: "realm-a", caller: "app2-backend", user: u2}
	a := e.do(b2, "POST", "/v1/connections/authorize", map[string]any{"integration": "app2-appdata", "owner": map[string]string{"type": "user"},
		"return_url": "https://app2.realm-a.test/connections/result"})
	if a.Status != 200 {
		t.Fatalf("authorize on app2: %d %s", a.Status, a.Raw)
	}
	if r := e.do(b2, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, e.consent(a.str("authorize_url"), "anna@gmail.test", nil))}); r.Status != 200 {
		t.Fatalf("complete on app2: %d %s", r.Status, r.Raw)
	}
	job := call{realm: "realm-a", caller: "app1-ingest"}
	jobToken := func() resp {
		return e.do(job, "POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user", "id": "user-anna"}})
	}
	if r := jobToken(); r.Status != 200 {
		t.Fatalf("delegated job before the removal: %d %s", r.Status, r.Raw)
	}

	// Orphan check of application 1, no user present: it sees her connection on
	// its own client only.
	backend1 := call{realm: "realm-a", caller: "app1-backend"}
	list := asList(t, e.get(backend1, "/v1/connections?owner_type=user&owner_id=user-anna"))
	if len(list) != 1 || list[0]["id"] != app1.str("id") {
		t.Fatalf("orphan check of app1 sees %v", list)
	}
	// A caller without may_revoke cannot do the same without her JWT.
	if r := e.do(call{realm: "realm-a", caller: "app1-ingest"}, "DELETE", "/v1/connections/"+app1.str("id"), nil); r.Status/100 != 4 {
		t.Fatalf("job without may_revoke: %d %s", r.Status, r.Raw)
	}
	if r := e.do(backend1, "DELETE", "/v1/connections/"+app1.str("id"), nil); r.Status != 204 {
		t.Fatalf("revoke by app1-backend without user JWT: %d %s", r.Status, r.Raw)
	}
	if n := e.mock.Stats().Revocations; n != 1 {
		t.Fatalf("provider revocations %d", n)
	}
	ev := (&backend{e: e, realm: "realm-a", caller: "app1-backend"}).waitEvent("connection.revoked")
	if ev["reason"] != "revoked_by_caller" || ev["connection"].(map[string]any)["id"] != app1.str("id") {
		t.Fatalf("event: %v", ev)
	}

	// The delegation went with the connection: the job gets no token, and the
	// same refusal as a job never delegated, with an audit row.
	if r := jobToken(); r.Status != 403 || r.str("code") != "delegation_required" {
		t.Fatalf("delegated job after the removal: %d %s", r.Status, r.Raw)
	}
	if list := asList(t, e.get(backend1, "/v1/connections?owner_id=user-anna")); len(list) != 0 {
		t.Fatalf("app1 still sees %v", list)
	}
	// Application 2 is untouched.
	if r := e.do(b2, "POST", "/v1/tokens", map[string]any{"integration": "app2-appdata", "owner": map[string]string{"type": "user"}}); r.Status != 200 {
		t.Fatalf("app2 after the removal from app1: %d %s", r.Status, r.Raw)
	}
	if rev := e.auditOf("connection.revoke"); len(rev) != 1 || rev[0] != "app1-backend|connection.revoke|success|revoked_by_caller" {
		t.Fatalf("audit of the revocation: %v", rev)
	}
}

// First connection, chained after login (section 5.7, V3): the consent URL
// carries the verified e-mail of the user token as login_hint, so the
// provider can skip its account chooser. An unverified e-mail is not used,
// and an existing connection's account always wins.
func TestFirstConnectionLoginHint(t *testing.T) {
	e := newEnv(t)
	hintOf := func(user string) string {
		t.Helper()
		c := call{realm: "realm-a", caller: "app1-backend", user: user}
		a := e.do(c, "POST", "/v1/connections/authorize", map[string]any{
			"integration": "drive-file", "owner": map[string]string{"type": "user"}, "return_url": returnA})
		if a.Status != 200 {
			t.Fatalf("authorize: %d %s", a.Status, a.Raw)
		}
		u, _ := url.Parse(a.str("authorize_url"))
		return u.Query().Get("login_hint")
	}
	user := func(sub, email string, verified bool) string {
		return e.sign("realm-a", map[string]any{"aud": "app1-api", "azp": "app1", "sub": sub,
			"email": email, "email_verified": verified})
	}
	if h := hintOf(user("user-gina", "gina@gmail.test", true)); h != "gina@gmail.test" {
		t.Errorf("verified e-mail: login_hint %q", h)
	}
	if h := hintOf(user("user-ugo", "ugo@gmail.test", false)); h != "" {
		t.Errorf("unverified e-mail: login_hint %q", h)
	}
	// With a connection on another account, the connection's account is the hint.
	if r := e.connect("realm-a", "user-hal", "hal.work@gmail.test", nil); r.Status != 200 {
		t.Fatalf("connect: %d %s", r.Status, r.Raw)
	}
	if h := hintOf(user("user-hal", "hal@gmail.test", true)); h != "hal.work@gmail.test" {
		t.Errorf("existing connection: login_hint %q", h)
	}
}

// WP 2.2: the 401 and 403 codes of section 6.7 that no other test reaches.
func TestCallerNotAllowedAndBearerRefusals(t *testing.T) {
	e := newEnv(t)
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)

	// app2-backend is configured, but drive-file is not among its integrations.
	c := call{realm: "realm-a", caller: "app2-backend", user: e.userToken("realm-a", "user-anna", "app2-api")}
	for _, path := range []string{"/v1/tokens", "/v1/connections/authorize"} {
		body := map[string]any{"integration": "drive-file", "return_url": "https://app2.realm-a.test/connections/result"}
		if r := e.do(c, "POST", path, body); r.Status != 403 || r.str("code") != "caller_not_allowed" {
			t.Fatalf("%s: %d %s", path, r.Status, r.Raw)
		}
	}

	// Authorization header forms that are not a bearer token.
	for name, h := range map[string]string{"basic": "Basic YTpi", "bearer without token": "Bearer ", "lowercase scheme": "bearer x", "garbage": "Bearer not.a.jwt"} {
		req := httptest.NewRequest("POST", "http://arcanum:8443/v1/tokens", strings.NewReader(`{"integration":"drive-file"}`))
		req.Header.Set("Authorization", h)
		rec := httptest.NewRecorder()
		e.callers.ServeHTTP(rec, req)
		if rec.Code != 401 || !strings.Contains(rec.Body.String(), "invalid_service_token") {
			t.Fatalf("%s: %d %s", name, rec.Code, rec.Body.String())
		}
	}

	// An expired service token and an expired user token.
	old := time.Now().Add(-time.Hour).Unix()
	expSvc := e.sign("realm-a", map[string]any{"aud": []string{"arcanum"}, "azp": "app1-backend", "sub": "s", "exp": old})
	req := httptest.NewRequest("GET", "http://arcanum:8443/v1/connections/conn_x", nil)
	req.Header.Set("Authorization", "Bearer "+expSvc)
	rec := httptest.NewRecorder()
	e.callers.ServeHTTP(rec, req)
	if rec.Code != 401 || !strings.Contains(rec.Body.String(), "invalid_service_token") {
		t.Fatalf("expired service token: %d %s", rec.Code, rec.Body.String())
	}
	expUser := e.sign("realm-a", map[string]any{"aud": "app1-api", "sub": "user-anna", "exp": old})
	r := e.do(call{realm: "realm-a", caller: "app1-backend", user: expUser}, "POST", "/v1/tokens", map[string]any{"integration": "drive-file"})
	if r.Status != 401 || r.str("code") != "invalid_user_token" {
		t.Fatalf("expired user token: %d %s", r.Status, r.Raw)
	}
	// A user JWT whose audience is another application's.
	r = e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app2-api")}, "POST", "/v1/tokens", map[string]any{"integration": "drive-file"})
	if r.Status != 401 || r.str("code") != "invalid_user_token" {
		t.Fatalf("audience of another application: %d %s", r.Status, r.Raw)
	}
	// Every refusal answers as application/problem+json and reveals no detail.
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/problem+json") {
		t.Fatalf("content type %q", ct)
	}
	if strings.Contains(rec.Body.String(), "exp") || strings.Contains(rec.Body.String(), "issuer") {
		t.Fatalf("a 401 body names the reason: %s", rec.Body.String())
	}
}
