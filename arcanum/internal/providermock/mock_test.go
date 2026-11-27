package providermock

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	redirect1 = "https://rp.test/cb1"
	redirect2 = "https://rp.test/cb2"
	verifier  = "verifier-0123456789-0123456789-0123456789"
)

func challenge() string {
	s := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

func setup(t *testing.T) (*Mock, *httptest.Server, *http.Client) {
	t.Helper()
	m := New("https://mock.test", Client{ID: "c1", Secret: "s1", RedirectURI: redirect1, RedirectURIs: []string{redirect2}})
	srv := httptest.NewServer(m.Handler())
	t.Cleanup(srv.Close)
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return m, srv, hc
}

func authorizeURL(srv *httptest.Server, redirect string, extra url.Values) string {
	q := url.Values{"client_id": {"c1"}, "redirect_uri": {redirect}, "response_type": {"code"},
		"scope": {"openid email profile"}, "state": {"st"}, "code_challenge": {challenge()},
		"code_challenge_method": {"S256"}}
	for k, v := range extra {
		q[k] = v
	}
	return srv.URL + "/o/oauth2/v2/auth?" + q.Encode()
}

// getCode runs a scripted consent and returns the code.
func getCode(t *testing.T, hc *http.Client, u string) string {
	t.Helper()
	res, err := hc.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	loc, err := url.Parse(res.Header.Get("Location"))
	if res.StatusCode != 302 || err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("no code: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	return loc.Query().Get("code")
}

func exchange(t *testing.T, hc *http.Client, srv *httptest.Server, form url.Values, basic ...string) (int, map[string]any) {
	t.Helper()
	req, _ := http.NewRequest("POST", srv.URL+"/token", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if len(basic) == 2 {
		req.SetBasicAuth(basic[0], basic[1])
	}
	res, err := hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var body map[string]any
	_ = json.NewDecoder(res.Body).Decode(&body)
	return res.StatusCode, body
}

func TestDiscoveryAndSignedIDToken(t *testing.T) {
	_, srv, hc := setup(t)
	var disc map[string]any
	res, _ := hc.Get(srv.URL + "/.well-known/openid-configuration")
	_ = json.NewDecoder(res.Body).Decode(&disc)
	res.Body.Close()
	if disc["issuer"] != "https://mock.test" || disc["jwks_uri"] != "https://mock.test/oauth2/v3/certs" {
		t.Fatalf("discovery: %v", disc)
	}

	cd := getCode(t, hc, authorizeURL(srv, redirect2, url.Values{"nonce": {"n-1"}, "mock_account": {"ann@x.test"}, "mock_auto": {"1"}}))
	// client_secret_basic, as Keycloak may send it.
	st, tok := exchange(t, hc, srv, url.Values{"grant_type": {"authorization_code"}, "code": {cd},
		"redirect_uri": {redirect2}, "code_verifier": {verifier}}, "c1", "s1")
	if st != 200 {
		t.Fatalf("exchange: %d %v", st, tok)
	}

	var set jose.JSONWebKeySet
	res, _ = hc.Get(srv.URL + "/oauth2/v3/certs")
	_ = json.NewDecoder(res.Body).Decode(&set)
	res.Body.Close()
	parsed, err := jwt.ParseSigned(tok["id_token"].(string), []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		t.Fatal(err)
	}
	var cl map[string]any
	if err := parsed.Claims(set.Keys[0].Key, &cl); err != nil {
		t.Fatalf("signature: %v", err)
	}
	if cl["nonce"] != "n-1" || cl["aud"] != "c1" || cl["iss"] != "https://mock.test" || cl["sub"] != Sub("ann@x.test") ||
		cl["email"] != "ann@x.test" || cl["given_name"] != "Ann" {
		t.Fatalf("claims: %v", cl)
	}

	req, _ := http.NewRequest("GET", srv.URL+"/v1/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tok["access_token"].(string))
	res, _ = hc.Do(req)
	var ui map[string]any
	_ = json.NewDecoder(res.Body).Decode(&ui)
	res.Body.Close()
	if res.StatusCode != 200 || ui["sub"] != Sub("ann@x.test") || ui["name"] != "Ann Mock" {
		t.Fatalf("userinfo: %d %v", res.StatusCode, ui)
	}
}

func page(t *testing.T, hc *http.Client, method, u string, form url.Values) (string, *http.Response) {
	t.Helper()
	var res *http.Response
	var err error
	if method == "POST" {
		res, err = hc.PostForm(u, form)
	} else {
		res, err = hc.Get(u)
	}
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	for _, id := range []string{"mock-signin", "mock-chooser", "mock-consent"} {
		if strings.Contains(string(b), `id="`+id+`"`) {
			return id, res
		}
	}
	return "redirect", res
}

func TestAccountChooserAndLoginHint(t *testing.T) {
	m, srv, hc := setup(t)
	consent := url.Values{"prompt": {"consent"}}

	// First visit: sign-in page, then consent; the browser is now signed in.
	u := authorizeURL(srv, redirect1, consent)
	if p, _ := page(t, hc, "GET", u, nil); p != "mock-signin" {
		t.Fatalf("first visit: %s", p)
	}
	if p, _ := page(t, hc, "POST", u, url.Values{"mock_account": {"ann@x.test"}}); p != "mock-consent" {
		t.Fatalf("after sign-in: %s", p)
	}
	if p, res := page(t, hc, "POST", u, url.Values{"mock_account": {"ann@x.test"}, "mock_decision": {"allow"}}); p != "redirect" || res.StatusCode != 302 {
		t.Fatalf("allow: %s", p)
	}

	// Second authorization without a hint: account chooser.
	if p, _ := page(t, hc, "GET", u, nil); p != "mock-chooser" {
		t.Fatalf("signed in, no hint: %s", p)
	}
	// With a hint naming the signed-in account: straight to consent.
	hinted := authorizeURL(srv, redirect1, url.Values{"prompt": {"consent"}, "login_hint": {"ann@x.test"}})
	if p, _ := page(t, hc, "GET", hinted, nil); p != "mock-consent" {
		t.Fatalf("hint_skips: %s", p)
	}
	// A hint naming another account: chooser.
	other := authorizeURL(srv, redirect1, url.Values{"prompt": {"consent"}, "login_hint": {"bob@x.test"}})
	if p, _ := page(t, hc, "GET", other, nil); p != "mock-chooser" {
		t.Fatalf("hint for another account: %s", p)
	}
	// "Use another account" leads to the sign-in page.
	if p, _ := page(t, hc, "POST", other, url.Values{"mock_step": {"other"}}); p != "mock-signin" {
		t.Fatalf("use another account: %s", p)
	}

	// account_chooser=always: the chooser even with a matching hint.
	m.Configure(Settings{AccountChooser: ChooserAlways})
	if p, _ := page(t, hc, "GET", hinted, nil); p != "mock-chooser" {
		t.Fatalf("always: %s", p)
	}
	if p, _ := page(t, hc, "POST", hinted, url.Values{"mock_account": {"ann@x.test"}}); p != "mock-consent" {
		t.Fatalf("always, after choosing: %s", p)
	}
}

func TestConsentSkippedWhenGrantedWithoutPromptConsent(t *testing.T) {
	_, srv, hc := setup(t)
	auto := url.Values{"mock_account": {"ann@x.test"}, "mock_auto": {"1"}}
	cd := getCode(t, hc, authorizeURL(srv, redirect1, auto))
	if st, _ := exchange(t, hc, srv, url.Values{"grant_type": {"authorization_code"}, "code": {cd},
		"redirect_uri": {redirect1}, "code_verifier": {verifier}, "client_id": {"c1"}, "client_secret": {"s1"}}); st != 200 {
		t.Fatal("exchange")
	}
	// Login again with a hint: no chooser, no consent, straight back.
	if p, res := page(t, hc, "GET", authorizeURL(srv, redirect1, url.Values{"login_hint": {"ann@x.test"}}), nil); p != "redirect" || res.StatusCode != 302 {
		t.Fatalf("returning login: %s", p)
	}
	// prompt=consent always shows the consent.
	if p, _ := page(t, hc, "GET", authorizeURL(srv, redirect1, url.Values{"login_hint": {"ann@x.test"}, "prompt": {"consent"}}), nil); p != "mock-consent" {
		t.Fatalf("prompt=consent: %s", p)
	}
}

func TestSecretRotation(t *testing.T) {
	m, srv, hc := setup(t)
	cd := getCode(t, hc, authorizeURL(srv, redirect1, url.Values{"mock_account": {"ann@x.test"}, "mock_auto": {"1"}}))
	_, tok := exchange(t, hc, srv, url.Values{"grant_type": {"authorization_code"}, "code": {cd},
		"redirect_uri": {redirect1}, "code_verifier": {verifier}, "client_id": {"c1"}, "client_secret": {"s1"}})
	rt := tok["refresh_token"].(string)
	refresh := func(secret string) int {
		st, _ := exchange(t, hc, srv, url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt},
			"client_id": {"c1"}, "client_secret": {secret}})
		return st
	}

	newSecret, err := m.RotateSecret("c1")
	if err != nil {
		t.Fatal(err)
	}
	if refresh("s1") != 200 || refresh(newSecret) != 200 {
		t.Fatal("both secrets must work before the old one is disabled")
	}
	if err := m.DisableOldSecrets("c1"); err != nil {
		t.Fatal(err)
	}
	if st := refresh("s1"); st != 401 {
		t.Fatalf("old secret after disable: %d", st)
	}
	if st := refresh(newSecret); st != 200 {
		t.Fatalf("new secret, same refresh token: %d", st)
	}
	if err := m.ResetSecrets("c1"); err != nil {
		t.Fatal(err)
	}
	if refresh("s1") != 200 || refresh(newSecret) != 401 {
		t.Fatal("after reset only the first secret works")
	}
}

func TestCodeLifetime(t *testing.T) {
	m, srv, hc := setup(t)
	m.Configure(Settings{CodeTTLS: -1}) // already expired
	cd := getCode(t, hc, authorizeURL(srv, redirect1, url.Values{"mock_account": {"ann@x.test"}, "mock_auto": {"1"}}))
	st, body := exchange(t, hc, srv, url.Values{"grant_type": {"authorization_code"}, "code": {cd},
		"redirect_uri": {redirect1}, "code_verifier": {verifier}, "client_id": {"c1"}, "client_secret": {"s1"}})
	if st != 400 || body["error"] != "invalid_grant" {
		t.Fatalf("expired code: %d %v", st, body)
	}
}
