// Package acceptance runs the Phase 0 acceptance tests of WP 0.5 (design
// section 9.8: T7, T8, T9, T13, T14) against real Postgres, the provider
// mock and JWTs signed by an in-test JWKS.
//
// The Arcanum under test is the one of an instance whose realm is realm-a
// (R23, R25). realm-b is another realm of the same Keycloak: its tokens are
// used only to show that they are refused.
//
// Set ARCANUM_TEST_DATABASE_URL to a superuser URL, for example
// postgres://postgres:test@127.0.0.1:55432/postgres?sslmode=disable.
// Each test runs in its own schema.
package acceptance

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/jackc/pgx/v5"

	"github.com/stefanofoti/arcanum/arcanum/internal/api"
	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/config"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/keycloak"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/providermock"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

const (
	publicURL   = "https://arcanum.test"
	callbackURL = publicURL + "/v1/oauth/callback"
	returnA     = "https://app1.realm-a.test/connections/result"
	scopeDrive  = "https://www.googleapis.com/auth/drive.file"
	scopeApp2   = "https://www.googleapis.com/auth/drive.appdata"
)

// env is one isolated Arcanum with its dependencies.
type env struct {
	t       *testing.T
	cfg     *config.Config
	st      *store.Store
	svc     *service.Service
	public  http.Handler
	callers http.Handler
	mock    *providermock.Mock
	mockSrv *httptest.Server
	keys    map[string]*rsa.PrivateKey // realm -> signing key
	schema  string
	kc      *fakeKeycloak

	adapters map[string]provider.Adapter
	log      *slog.Logger
}

// fakeKeycloak serves the admin-API calls of section 4.3a.
// Users exist and are enabled unless disabled or deleted.
type fakeKeycloak struct {
	mu       sync.Mutex
	disabled map[string]bool // realm/id
	deleted  map[string]bool
}

func (k *fakeKeycloak) set(realm, id string, disabled, deleted bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.disabled[realm+"/"+id], k.deleted[realm+"/"+id] = disabled, deleted
}

func (k *fakeKeycloak) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /realms/{realm}/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostForm.Get("client_id") != "arcanum-sync" || r.PostForm.Get("client_secret") != "kc-sync-secret" {
			w.WriteHeader(401)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "sync-token-" + r.PathValue("realm"), "expires_in": 300})
	})
	auth := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("Authorization") != "Bearer sync-token-"+r.PathValue("realm") {
			w.WriteHeader(401)
			return false
		}
		return true
	}
	mux.HandleFunc("GET /admin/realms/{realm}/users", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		q := r.URL.Query()
		if q.Get("enabled") != "false" {
			w.WriteHeader(400)
			return
		}
		k.mu.Lock()
		var ids []string
		for key, d := range k.disabled {
			if realm, id, _ := strings.Cut(key, "/"); d && realm == r.PathValue("realm") && !k.deleted[key] {
				ids = append(ids, id)
			}
		}
		k.mu.Unlock()
		sort.Strings(ids)
		first, _ := strconv.Atoi(q.Get("first"))
		max, _ := strconv.Atoi(q.Get("max"))
		page := []map[string]any{}
		for i := first; i < len(ids) && i < first+max; i++ {
			page = append(page, map[string]any{"id": ids[i], "enabled": false})
		}
		_ = json.NewEncoder(w).Encode(page)
	})
	mux.HandleFunc("GET /admin/realms/{realm}/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		if !auth(w, r) {
			return
		}
		key := r.PathValue("realm") + "/" + r.PathValue("id")
		k.mu.Lock()
		defer k.mu.Unlock()
		if k.deleted[key] {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": r.PathValue("id"), "enabled": !k.disabled[key]})
	})
	return mux
}

// newEnv builds the Arcanum under test. Each option changes the
// configuration before it is validated (the load test puts the production
// limits back).
func newEnv(t *testing.T, opts ...func(*config.Config)) *env {
	t.Helper()
	dbURL := os.Getenv("ARCANUM_TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("ARCANUM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	e := &env{t: t, keys: map[string]*rsa.PrivateKey{}}

	// Schema per test.
	admin, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	e.schema = "t_" + strings.ToLower(rand.Text())[:12]
	if _, err := admin.Exec(ctx, "CREATE SCHEMA "+e.schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = admin.Exec(context.Background(), "DROP SCHEMA "+e.schema+" CASCADE")
		admin.Close(context.Background())
	})

	// JWKS per realm, each with its own key. Arcanum is configured with
	// realm-a's only.
	jwks := http.NewServeMux()
	for _, realm := range []string{"realm-a", "realm-b"} {
		k, _ := rsa.GenerateKey(rand.Reader, 2048)
		e.keys[realm] = k
		set := jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: realm + "-k1", Algorithm: "RS256", Use: "sig"}}}
		jwks.HandleFunc("/"+realm+"/certs", func(w http.ResponseWriter, r *http.Request) { _ = json.NewEncoder(w).Encode(set) })
	}
	jwksSrv := httptest.NewServer(jwks)
	t.Cleanup(jwksSrv.Close)

	e.kc = &fakeKeycloak{disabled: map[string]bool{}, deleted: map[string]bool{}}
	kcSrv := httptest.NewServer(e.kc.handler())
	t.Cleanup(kcSrv.Close)

	// Provider mock with two OAuth clients.
	e.mock = providermock.New("https://google-mock.test",
		providermock.Client{ID: "google-app1", Secret: "s1", RedirectURI: callbackURL},
		providermock.Client{ID: "google-app2", Secret: "s2", RedirectURI: callbackURL})
	e.mockSrv = httptest.NewServer(e.mock.Handler())
	t.Cleanup(e.mockSrv.Close)

	dir := t.TempDir()
	write := func(name, content string) string {
		p := dir + "/" + name
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ep := &config.Endpoints{Authorize: e.mockSrv.URL + "/o/oauth2/v2/auth", Token: e.mockSrv.URL + "/token", Revoke: e.mockSrv.URL + "/revoke"}
	// Not via Validate's defaults: set explicitly below.
	cfg := &config.Config{
		Server:   config.Server{PublicURL: publicURL},
		Database: config.Database{MaxConns: 10},
		Issuer:   "https://kc.test/realms/realm-a", JWKSURL: jwksSrv.URL + "/realm-a/certs",
		KeycloakSyncClientID: "arcanum-sync", KeycloakSyncClientSecretFile: write("kca", "kc-sync-secret"),
		KeycloakTokenURL: kcSrv.URL + "/realms/realm-a/token", KeycloakAdminURL: kcSrv.URL + "/admin/realms/realm-a",
		OAuthClients: []config.OAuthClient{
			{ID: "google-app1", Provider: "google", ClientID: "google-app1", ClientSecretFile: write("g1", "s1"), Endpoints: ep},
			{ID: "google-app2", Provider: "google", ClientID: "google-app2", ClientSecretFile: write("g2", "s2"), Endpoints: ep},
		},
		Integrations: []config.Integration{
			{ID: "drive-file", OAuthClient: "google-app1", Scopes: []string{scopeDrive}, OwnerTypes: []string{"user"}},
			{ID: "app2-appdata", OAuthClient: "google-app2", Scopes: []string{scopeApp2}, OwnerTypes: []string{"user"}},
		},
		Callers: []config.Caller{
			{ID: "app1-backend", Integrations: []string{"drive-file"}, UserTokenAudiences: []string{"app1-api"}, MayDelegateTo: []string{"app1-ingest"}, MayRevoke: true,
				ReturnURLs: []string{returnA}},
			{ID: "app1-ingest", Integrations: []string{"drive-file"}, RequiresDelegation: true},
			{ID: "app2-backend", Integrations: []string{"app2-appdata"}, UserTokenAudiences: []string{"app2-api"},
				ReturnURLs: []string{"https://app2.realm-a.test/connections/result"}},
		},
		Keys: config.Keys{ActiveMasterKey: 1, MasterKeys: []config.MasterKey{{Version: 1, File: write("mk1", strings.Repeat("ab", 32))}}},
	}
	cfg.SuspensionMaxDays, cfg.AuditRetentionDays = 30, 400
	// Limits far above any test, so only the tests of the limits meet them (rate_limits_test.go).
	cfg.RateLimits = config.RateLimits{RequestsPerSecond: 1_000_000, TokensPerSecond: 1_000_000, TokensBurst: 1_000_000,
		AuthorizePerMinute: 1_000_000, RefreshBurst: 1_000_000, RefreshRefill: time.Millisecond, ProviderConcurrency: 1000}
	cfg.KeycloakSync = config.KeycloakSync{DisabledInterval: time.Minute, FullInterval: time.Hour}
	for _, o := range opts {
		o(cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	e.cfg = cfg

	kr, err := crypto.LoadKeyring(1, map[int]string{1: cfg.Keys.MasterKeys[0].File})
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(dbURL)
	q := u.Query()
	q.Set("search_path", e.schema)
	q.Set("transaction_timeout", "2s") // as the production role (section 6.8)
	u.RawQuery = q.Encode()
	e.st, err = store.Open(ctx, u.String(), "", cfg.Database.MaxConns)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.st.Close)
	if err := e.st.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	adapters := map[string]provider.Adapter{}
	for _, oc := range cfg.OAuthClients {
		adapters[oc.ID] = provider.NewGoogle(oc.ClientID, map[string]string{"google-app1": "s1", "google-app2": "s2"}[oc.ID],
			callbackURL, ep.Authorize, ep.Token, ep.Revoke)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if testing.Verbose() {
		log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	}
	e.svc = service.New(cfg, e.st, kr, adapters, log)
	e.svc.LeasePoll = 20 * time.Millisecond
	e.svc.EventSettle = 300 * time.Millisecond // section 6.8 value is 5 s; the late-commit test uses its own
	e.svc.SetKeycloak(&keycloak.Client{TokenURL: cfg.KeycloakTokenURL, AdminURL: cfg.KeycloakAdminURL,
		ClientID: cfg.KeycloakSyncClientID, ClientSecret: "kc-sync-secret", HTTP: kcSrv.Client()})
	e.adapters, e.log = adapters, log
	a := api.New(e.svc, auth.NewVerifier(cfg, nil), log, func(ctx context.Context) error { return e.st.Pool().Ping(ctx) })
	e.public, e.callers = recorded(a.Public()), recorded(a.Callers())
	return e
}

// --- tokens -----------------------------------------------------------------

func (e *env) sign(realm string, claims map[string]any) string {
	e.t.Helper()
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: e.keys[realm]},
		(&jose.SignerOptions{}).WithHeader("kid", realm+"-k1").WithType("JWT"))
	if err != nil {
		e.t.Fatal(err)
	}
	now := time.Now()
	base := map[string]any{"iss": "https://kc.test/realms/" + realm, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
	for k, v := range claims {
		base[k] = v
	}
	raw, err := jwt.Signed(sig).Claims(base).Serialize()
	if err != nil {
		e.t.Fatal(err)
	}
	return raw
}

// serviceToken is a client-credentials token of a caller.
func (e *env) serviceToken(realm, caller string) string {
	return e.sign(realm, map[string]any{"aud": []string{"arcanum"}, "azp": caller, "sub": "service-account-" + caller})
}

// userToken is the access token oauth2-proxy forwards for a user.
func (e *env) userToken(realm, sub, aud string) string {
	return e.sign(realm, map[string]any{"aud": aud, "azp": "app1", "sub": sub})
}

// --- calls ------------------------------------------------------------------

type call struct {
	realm, caller string       // service token: the realm that issues it, and its azp
	user          string       // user JWT, raw
	via           http.Handler // caller API to use; default the one of the env
}

type resp struct {
	Status int
	Body   map[string]any
	Raw    []byte
}

func (r resp) str(k string) string { s, _ := r.Body[k].(string); return s }

func (e *env) do(c call, method, path string, body any) resp {
	e.t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	// Plain HTTP on the instance's internal network (R24).
	req := httptest.NewRequest(method, "http://arcanum:8443"+path, &buf)
	if c.caller != "" {
		req.Header.Set("Authorization", "Bearer "+e.serviceToken(c.realm, c.caller))
	}
	if c.user != "" {
		req.Header.Set("X-User-Token", c.user)
	}
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h := c.via
	if h == nil {
		h = e.callers
	}
	h.ServeHTTP(rec, req)
	out := resp{Status: rec.Code, Raw: rec.Body.Bytes()}
	_ = json.Unmarshal(out.Raw, &out.Body)
	return out
}

// consent plays the browser: open the authorize URL at the mock as account,
// follow the redirect to the Arcanum callback, and return the URL the
// browser is finally sent to (the return URL with completion or error).
func (e *env) consent(authorizeURL, account string, extra url.Values) string {
	e.t.Helper()
	u, _ := url.Parse(authorizeURL)
	q := u.Query()
	q.Set("mock_account", account)
	q.Set("mock_auto", "1")
	for k, vs := range extra {
		q[k] = vs
	}
	u.RawQuery = q.Encode()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	r, err := client.Get(u.String())
	if err != nil {
		e.t.Fatal(err)
	}
	r.Body.Close()
	loc := r.Header.Get("Location")
	if !strings.HasPrefix(loc, callbackURL) {
		e.t.Fatalf("mock did not redirect to the callback: %d %s", r.StatusCode, loc)
	}
	cb, _ := url.Parse(loc)
	req := httptest.NewRequest("GET", cb.RequestURI(), nil)
	rec := httptest.NewRecorder()
	e.public.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound {
		e.t.Fatalf("callback: %d %s", rec.Code, rec.Body.String())
	}
	if rec.Header().Get("Referrer-Policy") != "no-referrer" {
		e.t.Fatal("callback must set Referrer-Policy: no-referrer")
	}
	return rec.Header().Get("Location")
}

func completionOf(t *testing.T, returnURL string) string {
	t.Helper()
	u, _ := url.Parse(returnURL)
	c := u.Query().Get("completion")
	if c == "" {
		t.Fatalf("no completion in %s", returnURL)
	}
	return c
}

// connect runs a whole consent for user sub in realm with app1-backend and
// returns the connection.
func (e *env) connect(realm, sub, account string, delegations []map[string]any) resp {
	e.t.Helper()
	ret := returnA
	ut := e.userToken(realm, sub, "app1-api")
	c := call{realm: realm, caller: "app1-backend", user: ut}
	body := map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}, "return_url": ret}
	if delegations != nil {
		body["delegations"] = delegations
	}
	a := e.do(c, "POST", "/v1/connections/authorize", body)
	if a.Status != 200 {
		e.t.Fatalf("authorize: %d %s", a.Status, a.Raw)
	}
	loc := e.consent(a.str("authorize_url"), account, nil)
	r := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(e.t, loc)})
	if r.Status != 200 {
		e.t.Fatalf("complete: %d %s", r.Status, r.Raw)
	}
	return r
}

func (e *env) tokenFor(realm, sub string) resp {
	return e.do(call{realm: realm, caller: "app1-backend", user: e.userToken(realm, sub, "app1-api")},
		"POST", "/v1/tokens", map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}})
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if _, err := e.st.Pool().Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatal(err)
	}
}

// events reads GET /events once.
func (e *env) events(realm, caller, after string, limit int) resp {
	q := url.Values{}
	if after != "" {
		q.Set("after", after)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	return e.do(call{realm: realm, caller: caller}, "GET", "/v1/events?"+q.Encode(), nil)
}

// backend plays the event poller of a backend (WP 2.11): it keeps a cursor
// and returns the new events of each poll.
type backend struct {
	e             *env
	realm, caller string
	cursor        string
}

func (b *backend) poll() []map[string]any {
	b.e.t.Helper()
	var out []map[string]any
	for {
		r := b.e.events(b.realm, b.caller, b.cursor, 100)
		if r.Status != 200 {
			b.e.t.Fatalf("GET /events: %d %s", r.Status, r.Raw)
		}
		for _, ev := range r.Body["events"].([]any) {
			out = append(out, ev.(map[string]any))
		}
		if c := r.str("next_cursor"); c != "" {
			b.cursor = c
		}
		if r.Body["has_more"] != true {
			return out
		}
	}
}

// waitEvent polls until an event of the type arrives, past the settle time.
func (b *backend) waitEvent(typ string) map[string]any {
	b.e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range b.poll() {
			if ev["type"] == typ {
				return ev
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	b.e.t.Fatalf("no %s event", typ)
	return nil
}

// otherInstance returns the caller API of an Arcanum that reads the same
// database with another master key: what a database restored on the wrong
// instance meets (decision 42).
func (e *env) otherInstance() http.Handler {
	e.t.Helper()
	kr, err := crypto.NewKeyring(1, map[int][]byte{1: bytes.Repeat([]byte{7}, 32)})
	if err != nil {
		e.t.Fatal(err)
	}
	svc := service.New(e.cfg, e.st, kr, e.adapters, e.log)
	a := api.New(svc, auth.NewVerifier(e.cfg, nil), e.log, func(ctx context.Context) error { return e.st.Pool().Ping(ctx) })
	return recorded(a.Callers())
}
