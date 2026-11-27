package acceptance

import (
	"bytes"
	"context"
	"net/http"
	"testing"

	"github.com/stefanofoti/arcanum/arcanum/internal/api"
	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

// serviceWith returns the caller API of a service on the env's database that
// holds the given master-key versions (the last one is active), as after a
// restart with a changed values file (section 4.7).
func (e *env) serviceWith(active int, versions map[int]byte) (*service.Service, http.Handler) {
	e.t.Helper()
	m := map[int][]byte{}
	for v, b := range versions {
		m[v] = bytes.Repeat([]byte{b}, 32)
	}
	kr, err := crypto.NewKeyring(active, m)
	if err != nil {
		e.t.Fatal(err)
	}
	svc := service.New(e.cfg, e.st, kr, e.adapters, e.log)
	svc.LeasePoll = e.svc.LeasePoll
	a := api.New(svc, auth.NewVerifier(e.cfg, nil), e.log, func(context.Context) error { return nil })
	return svc, recorded(a.Callers())
}

// T16, rotation: after the active version changes, every data key is moved
// to it, tokens are not re-encrypted, the old version can be removed, and the
// service keeps working throughout.
func TestT16MasterKeyRotation(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	// The harness key is 0xab (version 1).
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	// A consent that is not completed yet holds an encrypted provider code.
	carol := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-carol", "app1-api")}
	a := e.do(carol, "POST", "/v1/connections/authorize", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}, "return_url": returnA})
	loc := e.consent(a.str("authorize_url"), "carol@gmail.test", nil)

	before, err := e.svc.KeyStatus(ctx)
	if err != nil || before[1] != 3 || len(before) != 1 {
		t.Fatalf("rows per version before: %v %v", before, err)
	}
	var refreshBefore []byte
	if err := e.st.Pool().QueryRow(ctx, `SELECT refresh_token FROM connections WHERE owner_id = 'user-anna'`).Scan(&refreshBefore); err != nil {
		t.Fatal(err)
	}

	// Restart with version 2 active; version 1 is still read.
	svc2, api2 := e.serviceWith(2, map[int]byte{1: 0xab, 2: 0xcd})
	if r := e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api"), via: api2},
		"POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}}); r.Status != 200 {
		t.Fatalf("token on old rows under the new active key: %d %s", r.Status, r.Raw)
	}
	if err := svc2.RewrapKeys(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := svc2.KeyStatus(ctx)
	if after[2] != 3 || len(after) != 1 {
		t.Fatalf("rows per version after: %v", after)
	}
	var refreshAfter []byte
	_ = e.st.Pool().QueryRow(ctx, `SELECT refresh_token FROM connections WHERE owner_id = 'user-anna'`).Scan(&refreshAfter)
	if !bytes.Equal(refreshBefore, refreshAfter) {
		t.Fatal("the encrypted refresh token was written again: only the data key may change")
	}
	// Second run: nothing to do.
	if err := svc2.RewrapKeys(ctx); err != nil {
		t.Fatal(err)
	}

	// Version 1 is retired: removed from the configuration. Everything works.
	_, api3 := e.serviceWith(2, map[int]byte{2: 0xcd})
	for _, u := range []string{"user-anna", "user-bob"} {
		c := call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", u, "app1-api"), via: api3}
		if r := e.do(c, "POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}}); r.Status != 200 {
			t.Fatalf("%s without version 1: %d %s", u, r.Status, r.Raw)
		}
	}
	carol.via = api3
	if r := e.do(carol, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)}); r.Status != 200 {
		t.Fatalf("pending completion without version 1: %d %s", r.Status, r.Raw)
	}
	// The service with only version 1 can no longer read the rows.
	_, api1 := e.serviceWith(1, map[int]byte{1: 0xab})
	r := e.do(call{realm: "realm-a", caller: "app1-backend", user: e.userToken("realm-a", "user-anna", "app1-api"), via: api1},
		"POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}})
	if r.Status == 200 {
		t.Fatalf("version 1 alone released a token after the rotation: %s", r.Raw)
	}
}

// A row whose version is not loaded cannot be re-wrapped; the others are, and
// the failure is reported by the row count that stays on the old version.
func TestRewrapLeavesUnreadableRows(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	e.exec(`UPDATE connections SET master_key_version = 7 WHERE owner_id = 'user-bob'`)
	svc2, _ := e.serviceWith(2, map[int]byte{1: 0xab, 2: 0xcd})
	if err := svc2.RewrapKeys(ctx); err != nil {
		t.Fatal(err)
	}
	got, _ := svc2.KeyStatus(ctx)
	if got[2] != 1 || got[7] != 1 || len(got) != 2 {
		t.Fatalf("rows per version: %v", got)
	}
}

// T16, copies in the database: the encrypted refresh token in the access-token
// column, and a data key taken from another row, release nothing.
func TestT16CopiesInTheDatabase(t *testing.T) {
	e := newEnv(t)
	anna := e.connect("realm-a", "user-anna", "anna@gmail.test", nil)
	e.connect("realm-a", "user-bob", "bob@gmail.test", nil)
	e.exec(`UPDATE connections SET access_token = refresh_token, access_token_expires_at = now() + interval '1 hour' WHERE owner_id = 'user-anna'`)
	r := e.tokenFor("realm-a", "user-anna")
	if r.Status == 200 && r.str("access_token") != "" {
		t.Fatalf("a token was released from a copied ciphertext: %s", r.Raw)
	}
	_ = anna
	e.exec(`UPDATE connections SET access_token = NULL, access_token_expires_at = NULL`)
	e.exec(`UPDATE connections SET data_key = (SELECT data_key FROM connections WHERE owner_id = 'user-anna') WHERE owner_id = 'user-bob'`)
	r = e.tokenFor("realm-a", "user-bob")
	if r.Status == 200 {
		t.Fatalf("a token was released with a data key of another row: %s", r.Raw)
	}
}
