package acceptance

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func (e *env) get(c call, path string) resp { return e.do(c, "GET", path, nil) }

func bob(e *env) call {
	return call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-bob", "app1-api")}
}

func asList(t *testing.T, r resp) []map[string]any {
	t.Helper()
	if r.Status != 200 {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	raw, ok := r.Body["connections"].([]any)
	if !ok {
		t.Fatalf("connections is not a list: %s", r.Raw)
	}
	out := make([]map[string]any, len(raw))
	for i, x := range raw {
		out[i] = x.(map[string]any)
	}
	return out
}

func ids(list []map[string]any) []string {
	out := make([]string, len(list))
	for i, c := range list {
		out[i], _ = c["id"].(string)
	}
	return out
}

// GET /integrations (section 6.6): what the caller may use, and nothing of the others.
func TestIntegrationsEndpoint(t *testing.T) {
	e := newEnv(t)
	r := e.get(call{realm: "realm-a", caller: "app1-backend"}, "/v1/integrations")
	list, _ := r.Body["integrations"].([]any)
	if r.Status != 200 || len(list) != 1 {
		t.Fatalf("%d %s", r.Status, r.Raw)
	}
	in := list[0].(map[string]any)
	if in["id"] != "drive-file" || in["provider"] != "google" || in["scopes"].([]any)[0] != scopeDrive || in["owner_types"].([]any)[0] != "user" || len(in) != 4 {
		t.Fatalf("integration %v", in)
	}
	r = e.get(call{realm: "realm-a", caller: "app2-backend"}, "/v1/integrations")
	if l, _ := r.Body["integrations"].([]any); len(l) != 1 || l[0].(map[string]any)["id"] != "app2-appdata" {
		t.Fatalf("app2: %s", r.Raw)
	}
	// A job's integrations, too; no client secret or client id anywhere.
	r = e.get(call{realm: "realm-a", caller: "app1-ingest"}, "/v1/integrations")
	if r.Status != 200 || strings.Contains(string(r.Raw), "client") {
		t.Fatalf("job: %d %s", r.Status, r.Raw)
	}
}

// GET /connections and GET /connections/{id}: the contract of section 6.6.
func TestConnectionsListContract(t *testing.T) {
	e := newEnv(t)
	c := call{realm: "realm-a", caller: "app1-backend"}
	if l := asList(t, e.get(c, "/v1/connections")); l == nil || len(l) != 0 {
		t.Fatalf("an empty list must be [], got %v", l)
	}
	a := e.connect("realm-a", "user-anna", "anna@gmail.test", []map[string]any{{"caller": "app1-ingest", "integrations": []string{"drive-file"}}})
	b := e.connect("realm-a", "user-bob", "bob@gmail.test", nil)

	list := asList(t, e.get(c, "/v1/connections"))
	if !slices.Equal(ids(list), []string{min(a.str("id"), b.str("id")), max(a.str("id"), b.str("id"))}) {
		t.Fatalf("ids %v", ids(list))
	}
	var annaDoc map[string]any
	for _, x := range list {
		if x["id"] == a.str("id") {
			annaDoc = x
		}
	}
	// Every field of the document, with its type.
	for k, want := range map[string]string{"id": "string", "owner": "map", "oauth_client": "string", "provider": "string", "status": "string",
		"granted_scopes": "slice", "external_account": "map", "integrations": "slice", "delegations": "slice", "created_at": "string",
		"last_refresh_at": "string", "last_error": "nil"} {
		v, ok := annaDoc[k]
		if !ok {
			t.Fatalf("field %s missing: %v", k, annaDoc)
		}
		got := fmt.Sprintf("%T", v)
		switch want {
		case "string":
			ok = got == "string"
		case "map":
			ok = got == "map[string]interface {}"
		case "slice":
			ok = got == "[]interface {}"
		case "nil":
			ok = v == nil
		}
		if !ok {
			t.Fatalf("field %s is %s %v, want %s", k, got, v, want)
		}
	}
	if len(annaDoc) != 12 {
		t.Fatalf("%d fields: %v", len(annaDoc), annaDoc)
	}
	if annaDoc["owner"].(map[string]any)["id"] != "user-anna" || annaDoc["oauth_client"] != "google-app1" || annaDoc["provider"] != "google" || annaDoc["status"] != "active" {
		t.Fatalf("values: %v", annaDoc)
	}
	ints := annaDoc["integrations"].([]any)
	if len(ints) != 1 || ints[0].(map[string]any)["id"] != "drive-file" || ints[0].(map[string]any)["satisfied"] != true {
		t.Fatalf("integrations %v", ints)
	}
	dels := annaDoc["delegations"].([]any)
	if len(dels) != 1 || dels[0].(map[string]any)["caller"] != "app1-ingest" {
		t.Fatalf("delegations %v", dels)
	}
	// No secret of any kind in a connection document.
	for _, bad := range []string{"refresh_token", "access_token", "data_key", "master_key", "lease"} {
		if strings.Contains(string(e.get(c, "/v1/connections").Raw), bad) {
			t.Fatalf("the list carries %q", bad)
		}
	}
	// GET /connections/{id}: the same document.
	one := e.get(c, "/v1/connections/"+a.str("id"))
	if one.Status != 200 || len(one.Body) != 12 || one.str("id") != a.str("id") || one.str("created_at") != annaDoc["created_at"] {
		t.Fatalf("single: %d %s", one.Status, one.Raw)
	}

	// Filters.
	if got := ids(asList(t, e.get(c, "/v1/connections?owner_type=user&owner_id=user-anna"))); !slices.Equal(got, []string{a.str("id")}) {
		t.Fatalf("by owner: %v", got)
	}
	if got := asList(t, e.get(c, "/v1/connections?owner_id=nobody")); len(got) != 0 {
		t.Fatalf("by unknown owner: %v", got)
	}
	if got := asList(t, e.get(c, "/v1/connections?integration=drive-file")); len(got) != 2 || len(got[0]["integrations"].([]any)) != 1 {
		t.Fatalf("by integration: %v", got)
	}
	// Refused queries.
	for q, code := range map[string]string{"owner_type=robot": "invalid_request", "limit=abc": "invalid_request", "limit=1001": "invalid_request",
		"limit=-1": "invalid_request", "integration=app2-appdata": "caller_not_allowed", "integration=nope": "caller_not_allowed"} {
		if r := e.get(c, "/v1/connections?"+q); r.str("code") != code {
			t.Fatalf("%s: %d %s", q, r.Status, r.Raw)
		}
	}
	// Reading takes no user JWT; a connection is no one's secret from the caller that owns the client.
	if r := e.get(anna(e), "/v1/connections/"+b.str("id")); r.Status != 200 {
		t.Fatalf("with a user JWT of another user: %d %s", r.Status, r.Raw)
	}
}

// Paging: `limit` and `after` walk the whole list in id order, once each.
func TestConnectionsPaging(t *testing.T) {
	e := newEnv(t)
	c := call{realm: "realm-a", caller: "app1-backend"}
	for i := 0; i < 5; i++ {
		e.connect("realm-a", fmt.Sprintf("user-%d", i), fmt.Sprintf("u%d@gmail.test", i), nil)
	}
	var seen []string
	after := ""
	for page := 0; page < 10; page++ {
		path := "/v1/connections?limit=2"
		if after != "" {
			path += "&after=" + after
		}
		r := e.get(c, path)
		list := asList(t, r)
		seen = append(seen, ids(list)...)
		next, _ := r.Body["next_after"].(string)
		if next == "" {
			if len(list) > 2 {
				t.Fatalf("page of %d", len(list))
			}
			break
		}
		if len(list) != 2 || next != list[1]["id"] {
			t.Fatalf("page %d: %d items, next_after %q", page, len(list), next)
		}
		after = next
	}
	if len(seen) != 5 || !slices.IsSorted(seen) || len(slices.Compact(slices.Clone(seen))) != 5 {
		t.Fatalf("pages gave %v", seen)
	}
	if r := e.get(c, "/v1/connections?limit=5"); r.Body["next_after"] != nil {
		t.Fatalf("next_after on the last page: %s", r.Raw)
	}
}

// Visibility (R8): a caller sees only the connections of the OAuth clients its
// integrations use. Visibility follows the client, not the application.
func TestConnectionsVisibility(t *testing.T) {
	e := newEnv(t)
	a := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	app2 := call{realm: "realm-a", caller: "app2-backend"}
	if got := asList(t, e.get(app2, "/v1/connections")); len(got) != 0 {
		t.Fatalf("app2 sees %v", got)
	}
	if r := e.get(app2, "/v1/connections/"+a.str("id")); r.Status != 404 || r.str("code") != "connection_not_found" {
		t.Fatalf("app2 single: %d %s", r.Status, r.Raw)
	}
	if r := e.get(app2, "/v1/connections?owner_id=user-anna"); len(asList(t, r)) != 0 {
		t.Fatal("app2 finds anna by owner")
	}
	// An unknown id looks the same as an invisible one.
	if r := e.get(app2, "/v1/connections/conn_nope"); r.Status != 404 || r.str("code") != "connection_not_found" {
		t.Fatalf("unknown id: %d %s", r.Status, r.Raw)
	}
	// A caller given an integration on the same client sees the connection,
	// with its own integrations only. Decision 53 forbids such a configuration
	// between two applications; the configuration has no notion of application,
	// so the service cannot refuse it, and the rule is the operator's.
	e.cfg.Callers[2].Integrations = append(e.cfg.Callers[2].Integrations, "drive-file")
	got := asList(t, e.get(app2, "/v1/connections"))
	if len(got) != 1 || got[0]["id"] != a.str("id") {
		t.Fatalf("after sharing the client: %v", got)
	}
	var names []string
	for _, i := range got[0]["integrations"].([]any) {
		names = append(names, i.(map[string]any)["id"].(string))
	}
	if !slices.Equal(names, []string{"drive-file"}) {
		t.Fatalf("integrations shown to app2: %v", names)
	}
}

// PUT and DELETE /connections/{id}/delegations/{caller} (section 6.6): always
// with the owner's JWT, under the rules of `delegations` in authorize.
func TestDelegationEndpoints(t *testing.T) {
	e := newEnv(t)
	conn := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	path := "/v1/connections/" + conn.str("id") + "/delegations/app1-ingest"
	job := call{realm: "realm-a", caller: "app1-ingest"}
	ownerOf := map[string]any{"owner": map[string]string{"type": "user", "id": "user-anna"}}

	if r := e.tokens(job, ownerOf); r.str("code") != "delegation_required" {
		t.Fatalf("before the delegation: %d %s", r.Status, r.Raw)
	}
	put := func(c call, p string, ints ...string) resp {
		return e.do(c, "PUT", p, map[string]any{"integrations": ints})
	}

	// Refusals.
	if r := put(call{realm: "realm-a", caller: "app1-backend"}, path, "drive-file"); r.Status != 401 || r.str("code") != "invalid_user_token" {
		t.Fatalf("no user JWT: %d %s", r.Status, r.Raw)
	}
	if r := put(bob(e), path, "drive-file"); r.Status != 403 || r.str("code") != "owner_mismatch" {
		t.Fatalf("another user: %d %s", r.Status, r.Raw)
	}
	base := "/v1/connections/" + conn.str("id") + "/delegations/"
	for name, tc := range map[string]struct {
		path string
		ints []string
	}{
		"target outside may_delegate_to": {base + "app2-backend", []string{"app2-appdata"}},
		"undefined target":               {base + "ghost", []string{"drive-file"}},
		"integration the target lacks":   {path, []string{"nope"}},
		"integration of another client":  {path, []string{"app2-appdata"}},
		"no integrations":                {path, nil},
	} {
		if r := put(anna(e), tc.path, tc.ints...); r.Status != 403 || r.str("code") != "delegation_not_allowed" {
			t.Fatalf("%s: %d %s", name, r.Status, r.Raw)
		}
	}
	if r := put(anna(e), "/v1/connections/conn_nope/delegations/app1-ingest", "drive-file"); r.Status != 404 {
		t.Fatalf("unknown connection: %d %s", r.Status, r.Raw)
	}
	if r := put(call{realm: "realm-a", caller: "app2-backend", user: e.userToken("realm-a", "user-anna", "app2-api")}, path, "drive-file"); r.Status != 404 {
		t.Fatalf("a caller that does not see the connection: %d %s", r.Status, r.Raw)
	}
	if r := e.do(anna(e), "PUT", path, map[string]any{"integrations": []string{"drive-file"}, "extra": 1}); r.Status != 422 {
		t.Fatalf("unknown field: %d %s", r.Status, r.Raw)
	}
	if r := e.tokens(job, ownerOf); r.str("code") != "delegation_required" {
		t.Fatalf("a refused PUT granted something: %d %s", r.Status, r.Raw)
	}

	// Created, visible, effective; replaced; the job gets a token.
	r := put(anna(e), path, "drive-file")
	if r.Status != 200 || r.str("caller") != "app1-ingest" || len(r.Body["integrations"].([]any)) != 1 {
		t.Fatalf("PUT: %d %s", r.Status, r.Raw)
	}
	if got := e.get(call{realm: "realm-a", caller: "app1-backend"}, "/v1/connections/"+conn.str("id")); len(got.Body["delegations"].([]any)) != 1 {
		t.Fatalf("not visible in the connection: %s", got.Raw)
	}
	if r := e.tokens(job, ownerOf); r.Status != 200 {
		t.Fatalf("job with the delegation: %d %s", r.Status, r.Raw)
	}
	if r := put(anna(e), path, "drive-file"); r.Status != 200 {
		t.Fatalf("PUT again (replace): %d %s", r.Status, r.Raw)
	}
	var n int
	_ = e.st.Pool().QueryRow(t.Context(), `SELECT count(*) FROM delegations`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d delegation rows after a replace", n)
	}

	// DELETE: owner only; idempotent; effective at once.
	del := func(c call) resp { return e.do(c, "DELETE", path, nil) }
	if r := del(call{realm: "realm-a", caller: "app1-backend"}); r.Status != 401 {
		t.Fatalf("DELETE without a user JWT, though the caller may revoke: %d %s", r.Status, r.Raw)
	}
	if r := del(bob(e)); r.Status != 403 || r.str("code") != "owner_mismatch" {
		t.Fatalf("DELETE by another user: %d %s", r.Status, r.Raw)
	}
	if r := del(anna(e)); r.Status != 204 {
		t.Fatalf("DELETE: %d %s", r.Status, r.Raw)
	}
	if r := del(anna(e)); r.Status != 204 {
		t.Fatalf("DELETE again: %d %s", r.Status, r.Raw)
	}
	if r := e.tokens(job, ownerOf); r.str("code") != "delegation_required" {
		t.Fatalf("job after DELETE: %d %s", r.Status, r.Raw)
	}

	// A suspended owner changes nothing.
	e.exec(`UPDATE connections SET status = 'suspended', status_before_suspension = 'active'`)
	if r := put(anna(e), path, "drive-file"); r.Status != 403 || r.str("code") != "owner_suspended" {
		t.Fatalf("suspended: %d %s", r.Status, r.Raw)
	}
	// Every change and refusal is in the audit log.
	rows, _ := e.st.Repo().AuditRows(t.Context())
	seen := map[string]int{}
	for _, a := range rows {
		if strings.HasPrefix(a.Action, "delegation.") {
			seen[a.Action+"/"+a.Outcome]++
		}
	}
	if seen["delegation.put/success"] != 2 || seen["delegation.put/denied"] < 2 || seen["delegation.delete/success"] != 2 || seen["delegation.delete/denied"] != 1 {
		t.Fatalf("audit: %v", seen)
	}
}
