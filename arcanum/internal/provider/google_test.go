package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
)

const clientID = "client-1"

// idToken builds an unsigned ID token as the token endpoint returns it.
func idToken(claims map[string]any) string {
	b, _ := json.Marshal(claims)
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc(b) + "." + enc([]byte("sig"))
}

func goodID() string {
	return idToken(map[string]any{"sub": "g-123", "email": "a@gmail.test", "aud": clientID, "exp": time.Now().Add(time.Hour).Unix()})
}

// server answers every request with the given status and body, and keeps the
// last request's form.
type server struct {
	*httptest.Server
	form url.Values
	path string
}

func newServer(t *testing.T, status int, body string) *server {
	t.Helper()
	s := &server{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s.form, _ = url.ParseQuery(string(raw))
		s.path = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *server) adapter() *Google {
	return NewGoogle(clientID, "the-client-secret", "https://arcanum.example.ch/v1/oauth/callback", "", s.URL+"/token", s.URL+"/revoke")
}

func tokenJSON(extra map[string]any) string {
	m := map[string]any{"access_token": "at-1", "expires_in": 3599, "scope": "openid email https://www.googleapis.com/auth/drive.file", "token_type": "Bearer"}
	for k, v := range extra {
		m[k] = v
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// The consent URL: forced consent (R7), PKCE S256, offline access, incremental
// scopes, and the identity scopes that name the external account.
func TestAuthorizeURL(t *testing.T) {
	g := NewGoogle(clientID, "s", "https://arcanum.example.ch/v1/oauth/callback", "", "", "")
	u, err := url.Parse(g.AuthorizeURL(AuthorizeParams{State: "st", CodeChallenge: "ch", Scopes: []string{"https://www.googleapis.com/auth/drive.file", "email"}, LoginHint: "a@x.ch"}))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme+"://"+u.Host+u.Path != GoogleAuthorizeURL {
		t.Fatalf("endpoint %s", u)
	}
	q := u.Query()
	want := map[string]string{
		"client_id": clientID, "redirect_uri": "https://arcanum.example.ch/v1/oauth/callback", "response_type": "code",
		"state": "st", "code_challenge": "ch", "code_challenge_method": "S256", "access_type": "offline",
		"prompt": "consent", "include_granted_scopes": "true", "login_hint": "a@x.ch",
		"scope": "openid email https://www.googleapis.com/auth/drive.file",
	}
	for k, v := range want {
		if q.Get(k) != v {
			t.Errorf("%s = %q, want %q", k, q.Get(k), v)
		}
	}
	if strings.Contains(u.RawQuery, "client_secret") {
		t.Fatal("the consent URL carries the client secret")
	}
	g2 := NewGoogle(clientID, "s", "r", "", "", "")
	if q := mustQuery(t, g2.AuthorizeURL(AuthorizeParams{State: "s", CodeChallenge: "c"})); q.Has("login_hint") {
		t.Fatal("empty login hint was sent")
	}
}

func mustQuery(t *testing.T, raw string) url.Values {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query()
}

func TestExchangeCode(t *testing.T) {
	s := newServer(t, 200, tokenJSON(map[string]any{"refresh_token": "rt-1", "id_token": goodID()}))
	tk, err := s.adapter().ExchangeCode(context.Background(), "the-code", "the-verifier")
	if err != nil {
		t.Fatal(err)
	}
	if tk.AccessToken.Reveal() != "at-1" || tk.RefreshToken.Reveal() != "rt-1" || tk.Account.Sub != "g-123" || tk.Account.Email != "a@gmail.test" {
		t.Fatalf("tokens: %+v", tk)
	}
	if got := strings.Join(tk.Scopes, " "); got != "openid email https://www.googleapis.com/auth/drive.file" {
		t.Fatalf("granted scopes read from the response: %q", got)
	}
	if d := time.Until(tk.ExpiresAt); d < 3500*time.Second || d > 3600*time.Second {
		t.Fatalf("expiry %v", d)
	}
	for k, v := range map[string]string{"grant_type": "authorization_code", "code": "the-code", "code_verifier": "the-verifier",
		"client_id": clientID, "client_secret": "the-client-secret", "redirect_uri": "https://arcanum.example.ch/v1/oauth/callback"} {
		if s.form.Get(k) != v {
			t.Errorf("form %s = %q, want %q", k, s.form.Get(k), v)
		}
	}
}

// Responses that are 200 but unusable are provider_error, not a user matter.
func TestExchangeCodeUnusableResponses(t *testing.T) {
	cases := map[string]struct{ body, code string }{
		"no refresh token":            {tokenJSON(map[string]any{"id_token": goodID()}), "missing_refresh_token"},
		"no id token":                 {tokenJSON(map[string]any{"refresh_token": "rt"}), "missing_id_token"},
		"id token without sub":        {tokenJSON(map[string]any{"refresh_token": "rt", "id_token": idToken(map[string]any{"aud": clientID})}), "invalid_id_token"},
		"id token for another client": {tokenJSON(map[string]any{"refresh_token": "rt", "id_token": idToken(map[string]any{"sub": "x", "aud": "other"})}), "invalid_id_token"},
		"id token expired":            {tokenJSON(map[string]any{"refresh_token": "rt", "id_token": idToken(map[string]any{"sub": "x", "aud": clientID, "exp": time.Now().Add(-time.Hour).Unix()})}), "invalid_id_token"},
		"id token malformed":          {tokenJSON(map[string]any{"refresh_token": "rt", "id_token": "a.b"}), "invalid_id_token"},
		"no access token":             {`{"refresh_token":"rt","expires_in":3600,"id_token":"` + goodID() + `"}`, "unexpected_response"},
		"no expiry":                   {`{"access_token":"a","refresh_token":"rt","id_token":"` + goodID() + `"}`, "unexpected_response"},
		"not JSON":                    {`<html>`, "unexpected_response"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := newServer(t, 200, c.body).adapter().ExchangeCode(context.Background(), "c", "v")
			pe, ok := AsError(err)
			if !ok || pe.Kind != KindClient || pe.Code != c.code {
				t.Fatalf("got %v; want KindClient %s", err, c.code)
			}
		})
	}
	// The audience may be a list.
	body := tokenJSON(map[string]any{"refresh_token": "rt", "id_token": idToken(map[string]any{"sub": "x", "aud": []string{"other", clientID}})})
	if _, err := newServer(t, 200, body).adapter().ExchangeCode(context.Background(), "c", "v"); err != nil {
		t.Fatalf("audience list: %v", err)
	}
}

func TestRefresh(t *testing.T) {
	s := newServer(t, 200, tokenJSON(nil))
	tk, err := s.adapter().Refresh(context.Background(), secret.NewRefreshToken("rt-1"))
	if err != nil {
		t.Fatal(err)
	}
	if !tk.RefreshToken.IsZero() || tk.Account != nil {
		t.Fatalf("a refresh without a new refresh token or ID token: %+v", tk)
	}
	if s.form.Get("grant_type") != "refresh_token" || s.form.Get("refresh_token") != "rt-1" || s.form.Get("client_secret") != "the-client-secret" {
		t.Fatalf("form %v", s.form)
	}
	s2 := newServer(t, 200, tokenJSON(map[string]any{"refresh_token": "rt-2"}))
	tk, err = s2.adapter().Refresh(context.Background(), secret.NewRefreshToken("rt-1"))
	if err != nil || tk.RefreshToken.Reveal() != "rt-2" {
		t.Fatalf("a rotated refresh token is returned: %v %v", tk, err)
	}
}

// The table of section 6.7, "How the service maps provider responses at
// refresh time", at the adapter: kind, reason and code.
func TestErrorMapping(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		kind   Kind
		reason string
		code   string
	}{
		{"invalid_grant", 400, `{"error":"invalid_grant"}`, KindReauth, "invalid_grant", "invalid_grant"},
		{"interaction_required", 400, `{"error":"interaction_required"}`, KindReauth, "interaction_required", "interaction_required"},
		{"admin_policy_enforced", 400, `{"error":"admin_policy_enforced"}`, KindReauth, "admin_policy", "admin_policy_enforced"},
		{"invalid_grant on a 401", 401, `{"error":"invalid_grant"}`, KindReauth, "invalid_grant", "invalid_grant"},
		{"invalid_client", 401, `{"error":"invalid_client"}`, KindClient, "", "invalid_client"},
		{"unauthorized_client", 400, `{"error":"unauthorized_client"}`, KindClient, "", "unauthorized_client"},
		{"invalid_scope", 400, `{"error":"invalid_scope"}`, KindClient, "", "invalid_scope"},
		{"redirect_uri_mismatch", 400, `{"error":"redirect_uri_mismatch"}`, KindClient, "", "redirect_uri_mismatch"},
		{"4xx without a body", 403, ``, KindClient, "", "unexpected_response"},
		{"429", 429, `{"error":"rate_limit_exceeded"}`, KindUnavailable, "", "rate_limit_exceeded"},
		{"500", 500, `{"error":"server_error"}`, KindUnavailable, "", "server_error"},
		{"503 with an HTML body", 503, `<html>unavailable</html>`, KindUnavailable, "", ""},
		{"502", 502, ``, KindUnavailable, "", ""},
		// An error code in a 200 answer is an error all the same.
		{"error in a 200", 200, `{"error":"invalid_grant"}`, KindReauth, "invalid_grant", "invalid_grant"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a := newServer(t, c.status, c.body).adapter()
			for op, call := range map[string]func() error{
				"refresh":  func() error { _, err := a.Refresh(context.Background(), secret.NewRefreshToken("rt")); return err },
				"exchange": func() error { _, err := a.ExchangeCode(context.Background(), "c", "v"); return err },
			} {
				pe, ok := AsError(call())
				if !ok {
					t.Fatalf("%s: not a provider error", op)
				}
				if pe.Kind != c.kind || pe.Reason != c.reason || pe.Code != c.code || (c.status != 200 && pe.Status != c.status) {
					t.Fatalf("%s: %+v; want kind %d reason %q code %q", op, pe, c.kind, c.reason, c.code)
				}
			}
		})
	}
}

// A provider that does not answer in time is unavailable; the connection is
// not touched (the 10-second client timeout of section 5.4 is shortened here).
func TestTimeoutAndTransport(t *testing.T) {
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(300 * time.Millisecond) }))
	defer slow.Close()
	a := NewGoogle(clientID, "s", "r", "", slow.URL, slow.URL)
	a.HTTP.Timeout = 50 * time.Millisecond
	_, err := a.Refresh(context.Background(), secret.NewRefreshToken("rt"))
	if pe, ok := AsError(err); !ok || pe.Kind != KindUnavailable || pe.Code != "timeout" {
		t.Fatalf("timeout: %v", err)
	}
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	a = NewGoogle(clientID, "s", "r", "", dead.URL, dead.URL)
	_, err = a.Refresh(context.Background(), secret.NewRefreshToken("rt"))
	if pe, ok := AsError(err); !ok || pe.Kind != KindUnavailable {
		t.Fatalf("connection refused: %v", err)
	}
	if err := a.Revoke(context.Background(), secret.NewRefreshToken("rt")); err == nil {
		t.Fatal("revoke against a dead server succeeded")
	} else if pe, ok := AsError(err); !ok || pe.Kind != KindUnavailable {
		t.Fatalf("revoke transport: %v", err)
	}
}

// Revocation: Google's invalid_token means the grant is gone already, which is
// a success; any other failure is reported (section 6.7, flow 5.6).
func TestRevoke(t *testing.T) {
	for name, c := range map[string]struct {
		status int
		body   string
		kind   Kind // 0: success
	}{
		"revoked":                 {200, `{}`, 0},
		"already revoked":         {400, `{"error":"invalid_token","error_description":"Token expired or revoked"}`, 0},
		"other 4xx":               {400, `{"error":"invalid_request"}`, KindClient},
		"server error":            {500, ``, KindUnavailable},
		"invalid_grant on revoke": {400, `{"error":"invalid_grant"}`, KindReauth},
	} {
		t.Run(name, func(t *testing.T) {
			s := newServer(t, c.status, c.body)
			err := s.adapter().Revoke(context.Background(), secret.NewRefreshToken("rt-9"))
			if s.path != "/revoke" || s.form.Get("token") != "rt-9" {
				t.Fatalf("request: %s %v", s.path, s.form)
			}
			if c.kind == 0 {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if pe, ok := AsError(err); !ok || pe.Kind != c.kind {
				t.Fatalf("got %v; want kind %d", err, c.kind)
			}
		})
	}
}

// Nothing the adapter returns or prints carries a token or the client secret.
func TestNoSecretInErrors(t *testing.T) {
	s := newServer(t, 400, `{"error":"invalid_grant","error_description":"Bad rt-SECRET"}`)
	_, err := s.adapter().Refresh(context.Background(), secret.NewRefreshToken("rt-SECRET"))
	for _, out := range []string{err.Error(), fmt.Sprintf("%v %+v %#v", err, err, err)} {
		if strings.Contains(out, "rt-SECRET") || strings.Contains(out, "the-client-secret") || strings.Contains(out, "Bad") {
			t.Fatalf("error text carries provider or secret data: %s", out)
		}
	}
}

// Classify keeps one decision per row of the table, whatever the status.
func TestClassify(t *testing.T) {
	for _, c := range []struct {
		status int
		code   string
		kind   Kind
	}{
		{400, "invalid_grant", KindReauth}, {400, "interaction_required", KindReauth}, {400, "admin_policy_enforced", KindReauth},
		{401, "invalid_client", KindClient}, {400, "unauthorized_client", KindClient}, {404, "", KindClient},
		{429, "", KindUnavailable}, {500, "", KindUnavailable}, {599, "x", KindUnavailable},
	} {
		if got := Classify(c.status, c.code); got.Kind != c.kind {
			t.Errorf("Classify(%d, %q) = kind %d, want %d", c.status, c.code, got.Kind, c.kind)
		}
	}
}
