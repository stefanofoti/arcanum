// Package providermock is a Google-compatible OAuth and OpenID Connect
// provider for the prototype and the tests. It is never deployed outside them.
//
// Provider endpoints, as Google:
//
//	GET  /.well-known/openid-configuration  discovery
//	GET  /oauth2/v3/certs                    JWKS (RS256, key generated at start)
//	GET  /o/oauth2/v2/auth                   sign-in, account chooser and consent pages
//	POST /token                              authorization_code and refresh_token grants
//	GET  /v1/userinfo                        claims of the access token's account
//	POST /revoke                             revokes the whole grant
//
// Control endpoints, for tests:
//
//	POST /mock/config                  {"delay_ms":..,"access_token_ttl_s":..,"code_ttl_s":..,
//	                                    "rotate_refresh":..,"account_chooser":"hint_skips"|"always"}
//	POST /mock/remove-access           ?email=..: the user removes access from their account page
//	POST /mock/secrets/rotate          ?client=..: adds a client secret and returns it; the old one stays valid
//	POST /mock/secrets/disable-old     ?client=..: disables every secret of the client but the newest
//	POST /mock/secrets/reset           ?client=..: back to the first secret only
//	GET  /mock/stats                   counters of code exchanges, refreshes and revocations
//
// Scripts skip the pages with mock_account=<email>&mock_auto=1 on the
// authorize URL. In a browser the mock keeps a session cookie with the
// accounts signed in, like Google, so a second authorization in the same
// browser shows the account chooser. Whether a login_hint skips it is the
// account_chooser setting: "hint_skips" (the default) or "always". The real
// behaviour is V3 of the design.
package providermock

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Client is an OAuth client registered with the mock.
type Client struct {
	ID           string
	Secret       string   // first client secret
	RedirectURI  string   // a registered redirect URI
	RedirectURIs []string // further registered redirect URIs
}

// Account chooser behaviour, for V3.
const (
	ChooserHintSkips = "hint_skips" // a login_hint naming a signed-in account skips the chooser
	ChooserAlways    = "always"     // the chooser is shown whenever an account is signed in
)

// Settings change the mock's behaviour at run time.
type Settings struct {
	DelayMS         int    `json:"delay_ms"`           // added to every refresh, for T9
	AccessTokenTTLS int    `json:"access_token_ttl_s"` // default 3599, as Google
	CodeTTLS        int    `json:"code_ttl_s"`         // default 600
	RotateRefresh   bool   `json:"rotate_refresh"`     // issue a new refresh token on every refresh
	AccountChooser  string `json:"account_chooser"`    // ChooserHintSkips (default) or ChooserAlways
}

// Stats counts calls that tests assert on.
type Stats struct {
	CodeExchanges int64 `json:"code_exchanges"`
	Refreshes     int64 `json:"refreshes"`
	Revocations   int64 `json:"revocations"`
	// MaxRefreshInFlight is the most refresh calls answered at the same
	// time since the mock started: the load test checks the provider
	// concurrency limit with it.
	MaxRefreshInFlight int64 `json:"max_refresh_in_flight"`
}

type clientSecret struct {
	value    string
	disabled bool
}

type client struct {
	id        string
	redirects []string
	first     string // the secret the client was registered with
	secrets   []*clientSecret
}

type grant struct {
	client  string
	account string // e-mail
	scopes  map[string]bool
	revoked bool
}

type code struct {
	client, redirect, challenge, account, nonce string
	scopes                                      []string
	issued                                      time.Time
	used                                        bool
}

// Mock is the provider state.
type Mock struct {
	Issuer string
	key    *rsa.PrivateKey
	kid    string
	signer jose.Signer

	mu       sync.Mutex
	clients  map[string]*client
	settings Settings
	codes    map[string]*code
	grants   map[string]*grant // refresh token -> grant
	access   map[string]*grant // access token -> grant

	codeExchanges, refreshes, revocations atomic.Int64
	refreshInFlight, maxRefreshInFlight   atomic.Int64

	// BeforeRefreshResponse, when set, runs during every refresh before the
	// answer is sent. Tests use it to inspect the database while Arcanum
	// waits for the provider (T9).
	BeforeRefreshResponse func()
}

// New returns a mock with the given clients.
func New(issuer string, clients ...Client) *Mock {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	kid := randomString("mock-")[:17]
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
		(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid))
	if err != nil {
		panic(err)
	}
	m := &Mock{
		Issuer:   strings.TrimSuffix(issuer, "/"),
		key:      key,
		kid:      kid,
		signer:   signer,
		clients:  map[string]*client{},
		settings: defaults(Settings{}),
		codes:    map[string]*code{},
		grants:   map[string]*grant{},
		access:   map[string]*grant{},
	}
	for _, c := range clients {
		cl := &client{id: c.ID, first: c.Secret, secrets: []*clientSecret{{value: c.Secret}}}
		if c.RedirectURI != "" {
			cl.redirects = append(cl.redirects, c.RedirectURI)
		}
		cl.redirects = append(cl.redirects, c.RedirectURIs...)
		m.clients[c.ID] = cl
	}
	return m
}

func defaults(s Settings) Settings {
	if s.AccessTokenTTLS == 0 {
		s.AccessTokenTTLS = 3599
	}
	if s.CodeTTLS == 0 {
		s.CodeTTLS = 600
	}
	if s.AccountChooser == "" {
		s.AccountChooser = ChooserHintSkips
	}
	return s
}

// Configure replaces the settings; zero values keep their defaults.
func (m *Mock) Configure(s Settings) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings = defaults(s)
}

// Stats returns the counters.
func (m *Mock) Stats() Stats {
	return Stats{m.codeExchanges.Load(), m.refreshes.Load(), m.revocations.Load(), m.maxRefreshInFlight.Load()}
}

// RemoveAccess simulates the user removing the app from their account page.
func (m *Mock) RemoveAccess(email string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, g := range m.grants {
		if g.account == email {
			g.revoked = true
		}
	}
}

// RotateSecret adds a new secret to a client and returns it. The earlier
// secrets stay valid until DisableOldSecrets, as in the Google console.
func (m *Mock) RotateSecret(clientID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	if !ok {
		return "", fmt.Errorf("unknown client %q", clientID)
	}
	s := randomString("mock-secret-")
	c.secrets = append(c.secrets, &clientSecret{value: s})
	return s, nil
}

// DisableOldSecrets disables every secret of a client but the newest.
func (m *Mock) DisableOldSecrets(clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	if !ok {
		return fmt.Errorf("unknown client %q", clientID)
	}
	for _, s := range c.secrets[:len(c.secrets)-1] {
		s.disabled = true
	}
	return nil
}

// ResetSecrets leaves the client with its first secret only.
func (m *Mock) ResetSecrets(clientID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[clientID]
	if !ok {
		return fmt.Errorf("unknown client %q", clientID)
	}
	c.secrets = []*clientSecret{{value: c.first}}
	return nil
}

// AccessTokenValid reports whether an access token was issued and not revoked.
func (m *Mock) AccessTokenValid(tok string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.access[tok]
	return ok && !g.revoked
}

// Sub is the stable external subject of a mock account.
func Sub(email string) string {
	h := sha256.Sum256([]byte("mock-sub/" + email))
	var b strings.Builder
	for _, x := range h[:10] {
		fmt.Fprintf(&b, "%d", x%10)
	}
	return "1" + b.String()
}

// Handler returns the HTTP handler.
func (m *Mock) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", m.discovery)
	mux.HandleFunc("GET /oauth2/v3/certs", m.jwks)
	mux.HandleFunc("GET /o/oauth2/v2/auth", m.authorize)
	mux.HandleFunc("POST /o/oauth2/v2/auth", m.authorize)
	mux.HandleFunc("POST /token", m.token)
	mux.HandleFunc("GET /v1/userinfo", m.userinfo)
	mux.HandleFunc("POST /revoke", m.revoke)
	mux.HandleFunc("POST /mock/config", func(w http.ResponseWriter, r *http.Request) {
		var s Settings
		if err := json.NewDecoder(r.Body).Decode(&s); err != nil {
			http.Error(w, err.Error(), 400)
			return
		}
		if s.AccountChooser != "" && s.AccountChooser != ChooserHintSkips && s.AccountChooser != ChooserAlways {
			http.Error(w, "account_chooser must be hint_skips or always", 400)
			return
		}
		m.Configure(s)
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /mock/remove-access", func(w http.ResponseWriter, r *http.Request) {
		m.RemoveAccess(r.URL.Query().Get("email"))
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /mock/secrets/rotate", func(w http.ResponseWriter, r *http.Request) {
		s, err := m.RotateSecret(r.URL.Query().Get("client"))
		if err != nil {
			http.Error(w, err.Error(), 404)
			return
		}
		writeJSON(w, 200, map[string]string{"secret": s})
	})
	mux.HandleFunc("POST /mock/secrets/disable-old", func(w http.ResponseWriter, r *http.Request) {
		if err := m.DisableOldSecrets(r.URL.Query().Get("client")); err != nil {
			http.Error(w, err.Error(), 404)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("POST /mock/secrets/reset", func(w http.ResponseWriter, r *http.Request) {
		if err := m.ResetSecrets(r.URL.Query().Get("client")); err != nil {
			http.Error(w, err.Error(), 404)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc("GET /mock/stats", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, m.Stats())
	})
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	return mux
}

func (m *Mock) discovery(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"issuer":                                m.Issuer,
		"authorization_endpoint":                m.Issuer + "/o/oauth2/v2/auth",
		"token_endpoint":                        m.Issuer + "/token",
		"userinfo_endpoint":                     m.Issuer + "/v1/userinfo",
		"revocation_endpoint":                   m.Issuer + "/revoke",
		"jwks_uri":                              m.Issuer + "/oauth2/v3/certs",
		"response_types_supported":              []string{"code"},
		"subject_types_supported":               []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"},
		"scopes_supported":                      []string{"openid", "email", "profile"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "client_secret_basic"},
		"code_challenge_methods_supported":      []string{"S256"},
		"grant_types_supported":                 []string{"authorization_code", "refresh_token"},
		"claims_supported": []string{"aud", "email", "email_verified", "exp", "family_name", "given_name",
			"iat", "iss", "name", "nonce", "sub"},
	})
}

func (m *Mock) jwks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
		{Key: &m.key.PublicKey, KeyID: m.kid, Algorithm: "RS256", Use: "sig"},
	}})
}

// Pages. Each has an id that browser tests look for.
var pages = template.Must(template.New("").Parse(`
{{define "head"}}<!doctype html>
<html><head><meta charset="utf-8"><title>Mock provider</title>
<style>body{font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem}
li{font-family:monospace}button{margin:.25rem .5rem .25rem 0}</style></head><body>
<p><small>Mock provider, not Google</small></p>{{end}}
{{define "hidden"}}{{range $k, $v := .Params}}<input type="hidden" name="{{$k}}" value="{{$v}}">{{end}}{{end}}

{{define "signin"}}{{template "head"}}<main id="mock-signin">
<h1>Sign in</h1><p>to continue to <b>{{.Client}}</b></p>
<form method="post">{{template "hidden" .}}
<p><label>Account <input name="mock_account" value="{{.Hint}}" required></label></p>
<p><button id="mock-next">Next</button></p></form></main></body></html>{{end}}

{{define "chooser"}}{{template "head"}}<main id="mock-chooser">
<h1>Choose an account</h1><p>to continue to <b>{{.Client}}</b></p>
<form method="post">{{template "hidden" .}}
{{range .Accounts}}<p><button name="mock_account" value="{{.}}">{{.}}</button></p>{{end}}
<p><button name="mock_step" value="other" formnovalidate>Use another account</button></p>
</form></main></body></html>{{end}}

{{define "consent"}}{{template "head"}}<main id="mock-consent">
<h1>{{.Client}} wants access to your account</h1><p id="mock-account">{{.Account}}</p>
<ul>{{range .Scopes}}<li>{{.}}</li>{{end}}</ul>
<form method="post">{{template "hidden" .}}<input type="hidden" name="mock_account" value="{{.Account}}">
<p><button id="mock-allow" name="mock_decision" value="allow">Allow</button>
<button id="mock-deny" name="mock_decision" value="deny">Deny</button></p>
</form></main></body></html>{{end}}`))

func (m *Mock) authorize(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	q := r.Form
	m.mu.Lock()
	c, ok := m.clients[q.Get("client_id")]
	settings := m.settings
	m.mu.Unlock()
	redirectURI := q.Get("redirect_uri")
	if !ok || !slices.Contains(c.redirects, redirectURI) {
		http.Error(w, "invalid client_id or redirect_uri", 400)
		return
	}
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		http.Error(w, "response_type=code and PKCE S256 are required", 400)
		return
	}
	redirect, _ := url.Parse(redirectURI)
	back := url.Values{"state": {q.Get("state")}}
	scopes := strings.Fields(q.Get("scope"))
	page := map[string]any{"Client": c.id, "Scopes": scopes, "Params": nonMockParams(q)}

	account := q.Get("mock_account")
	decision := q.Get("mock_decision")
	if decision == "deny" {
		back.Set("error", "access_denied")
		redirect.RawQuery = back.Encode()
		http.Redirect(w, r, redirect.String(), http.StatusFound)
		return
	}
	if account != "" && (decision == "allow" || q.Get("mock_auto") != "") {
		m.approve(w, r, c, q, account, scopes, redirect, back)
		return
	}

	if account == "" { // pick the account
		signedIn := sessionAccounts(r)
		hint := q.Get("login_hint")
		switch {
		case hint != "" && settings.AccountChooser == ChooserHintSkips && slices.Contains(signedIn, hint):
			account = hint
		case len(signedIn) > 0 && q.Get("mock_step") != "other":
			page["Accounts"] = signedIn
			render(w, "chooser", page)
			return
		default:
			page["Hint"] = hint
			render(w, "signin", page)
			return
		}
	}
	// Consent is skipped when the account already granted every scope and
	// the client did not ask for prompt=consent, as Google does.
	if !slices.Contains(strings.Fields(q.Get("prompt")), "consent") && m.granted(c.id, account, scopes) {
		m.approve(w, r, c, q, account, scopes, redirect, back)
		return
	}
	page["Account"] = account
	render(w, "consent", page)
}

func (m *Mock) approve(w http.ResponseWriter, r *http.Request, c *client, q url.Values, account string,
	scopes []string, redirect *url.URL, back url.Values) {
	if only := q.Get("mock_grant_only"); only != "" { // partial consent
		scopes = strings.Fields(only)
	}
	cd := randomString("mock-code-")
	m.mu.Lock()
	m.codes[cd] = &code{client: c.id, redirect: redirect.String(), challenge: q.Get("code_challenge"),
		account: account, nonce: q.Get("nonce"), scopes: scopes, issued: time.Now()}
	m.mu.Unlock()
	setSession(w, r, account)
	back.Set("code", cd)
	back.Set("scope", strings.Join(scopes, " "))
	redirect.RawQuery = back.Encode()
	http.Redirect(w, r, redirect.String(), http.StatusFound)
}

// granted reports whether a valid grant of the account covers the scopes.
func (m *Mock) granted(clientID, account string, scopes []string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	have := map[string]bool{}
	for _, g := range m.grants {
		if g.client == clientID && g.account == account && !g.revoked {
			for s := range g.scopes {
				have[s] = true
			}
		}
	}
	for _, s := range scopes {
		if !have[s] {
			return false
		}
	}
	return len(have) > 0
}

const sessionCookie = "mock_session"

func sessionAccounts(r *http.Request) []string {
	ck, err := r.Cookie(sessionCookie)
	if err != nil {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(ck.Value)
	if err != nil {
		return nil
	}
	var accounts []string
	_ = json.Unmarshal(raw, &accounts)
	return accounts
}

func setSession(w http.ResponseWriter, r *http.Request, account string) {
	accounts := sessionAccounts(r)
	if !slices.Contains(accounts, account) {
		accounts = append(accounts, account)
	}
	raw, _ := json.Marshal(accounts)
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: base64.RawURLEncoding.EncodeToString(raw),
		Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode})
}

func nonMockParams(q url.Values) map[string]string {
	params := map[string]string{}
	for k := range q {
		if !strings.HasPrefix(k, "mock_") {
			params[k] = q.Get(k)
		}
	}
	return params
}

func render(w http.ResponseWriter, name string, data map[string]any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = pages.ExecuteTemplate(w, name, data)
}

// clientAuth checks client_secret_basic or client_secret_post against the
// enabled secrets of the client.
func (m *Mock) clientAuth(r *http.Request) (*client, bool) {
	id, secret, basic := r.BasicAuth()
	if basic {
		id, _ = url.QueryUnescape(id)
		secret, _ = url.QueryUnescape(secret)
	} else {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.clients[id]
	if !ok {
		return nil, false
	}
	for _, s := range c.secrets {
		if !s.disabled && subtle.ConstantTimeCompare([]byte(s.value), []byte(secret)) == 1 {
			return c, true
		}
	}
	return nil, false
}

func (m *Mock) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	c, ok := m.clientAuth(r)
	if !ok {
		oauthError(w, 401, "invalid_client")
		return
	}
	switch r.PostForm.Get("grant_type") {
	case "authorization_code":
		m.exchange(w, r, c)
	case "refresh_token":
		m.refresh(w, r, c)
	default:
		oauthError(w, 400, "unsupported_grant_type")
	}
}

func (m *Mock) exchange(w http.ResponseWriter, r *http.Request, c *client) {
	m.codeExchanges.Add(1)
	m.mu.Lock()
	defer m.mu.Unlock()
	cd, ok := m.codes[r.PostForm.Get("code")]
	if !ok || cd.used || cd.client != c.id || cd.redirect != r.PostForm.Get("redirect_uri") ||
		time.Since(cd.issued) > time.Duration(m.settings.CodeTTLS)*time.Second {
		oauthError(w, 400, "invalid_grant")
		return
	}
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != cd.challenge {
		oauthError(w, 400, "invalid_grant")
		return
	}
	cd.used = true

	// include_granted_scopes: the new grant covers earlier grants of the same
	// account and client that are still valid.
	g := &grant{client: c.id, account: cd.account, scopes: map[string]bool{}}
	for _, old := range m.grants {
		if old.client == c.id && old.account == cd.account && !old.revoked {
			for s := range old.scopes {
				g.scopes[s] = true
			}
		}
	}
	for _, s := range cd.scopes {
		g.scopes[s] = true
	}
	rt := randomString("mock-rt-")
	m.grants[rt] = g
	m.issue(w, c, g, rt, cd.nonce, true)
}

func (m *Mock) refresh(w http.ResponseWriter, r *http.Request, c *client) {
	m.refreshes.Add(1)
	n := m.refreshInFlight.Add(1)
	defer m.refreshInFlight.Add(-1)
	for {
		if max := m.maxRefreshInFlight.Load(); n <= max || m.maxRefreshInFlight.CompareAndSwap(max, n) {
			break
		}
	}
	m.mu.Lock()
	delay := time.Duration(m.settings.DelayMS) * time.Millisecond
	hook := m.BeforeRefreshResponse
	m.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if hook != nil {
		hook()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rt := r.PostForm.Get("refresh_token")
	g, ok := m.grants[rt]
	if !ok || g.revoked || g.client != c.id {
		oauthError(w, 400, "invalid_grant")
		return
	}
	newRT := ""
	if m.settings.RotateRefresh {
		newRT = randomString("mock-rt-")
		m.grants[newRT] = g
	}
	m.issue(w, c, g, newRT, "", false)
}

// issue writes a token response. Called with m.mu held.
func (m *Mock) issue(w http.ResponseWriter, c *client, g *grant, rt, nonce string, withIDToken bool) {
	at := randomString("mock-at-")
	m.access[at] = g
	var scopes []string
	for s := range g.scopes {
		scopes = append(scopes, s)
	}
	resp := map[string]any{
		"access_token": at,
		"token_type":   "Bearer",
		"expires_in":   m.settings.AccessTokenTTLS,
		"scope":        strings.Join(scopes, " "),
	}
	if rt != "" {
		resp["refresh_token"] = rt
	}
	if withIDToken {
		idt, err := m.idToken(c.id, g, nonce)
		if err != nil {
			oauthError(w, 500, "server_error")
			return
		}
		resp["id_token"] = idt
	}
	writeJSON(w, 200, resp)
}

// accountClaims are the claims of an account for the granted scopes. The
// e-mail is always present: Arcanum reads it from the ID token of every
// connection, whatever the integration's scopes.
func accountClaims(g *grant) map[string]any {
	cl := map[string]any{"sub": Sub(g.account), "email": g.account, "email_verified": true}
	if local, _, _ := strings.Cut(g.account, "@"); g.scopes["profile"] && local != "" {
		given := strings.ToUpper(local[:1]) + local[1:]
		cl["given_name"], cl["family_name"], cl["name"] = given, "Mock", given+" Mock"
	}
	return cl
}

// idToken is an ID token signed with the mock's RS256 key.
func (m *Mock) idToken(aud string, g *grant, nonce string) (string, error) {
	cl := accountClaims(g)
	now := time.Now()
	cl["iss"], cl["aud"], cl["azp"] = m.Issuer, aud, aud
	cl["iat"], cl["exp"] = now.Unix(), now.Add(time.Hour).Unix()
	if nonce != "" {
		cl["nonce"] = nonce
	}
	payload, err := json.Marshal(cl)
	if err != nil {
		return "", err
	}
	jws, err := m.signer.Sign(payload)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

func (m *Mock) userinfo(w http.ResponseWriter, r *http.Request) {
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	m.mu.Lock()
	g, found := m.access[tok]
	valid := ok && found && !g.revoked
	m.mu.Unlock()
	if !valid {
		w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token"`)
		oauthError(w, 401, "invalid_token")
		return
	}
	writeJSON(w, 200, accountClaims(g))
}

func (m *Mock) revoke(w http.ResponseWriter, r *http.Request) {
	m.revocations.Add(1)
	_ = r.ParseForm()
	tok := r.PostForm.Get("token")
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[tok]
	if !ok {
		g, ok = m.access[tok]
	}
	if !ok {
		oauthError(w, 400, "invalid_token")
		return
	}
	g.revoked = true
	w.WriteHeader(200)
}

func oauthError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error": code})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func randomString(prefix string) string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}
