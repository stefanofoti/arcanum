// Command provider-probe answers V9 (authorization code lifetime) and V14
// (client-secret rotation) of the design against an OAuth provider: the
// provider mock of the prototype, or Google with a real test client. It talks
// to the provider directly, never through Arcanum, and prints one JSON line
// per result.
//
//	provider-probe [flags] code-lifetime -delays 30s,2m,5m,6m
//	provider-probe [flags] refresh-token -out rt.txt        consent once, keep the refresh token
//	provider-probe [flags] refresh -rt rt.txt                refresh with -client-secret-file
//	provider-probe [flags] revoke -rt rt.txt                 clean up
//
// Paste mode, when the probe cannot run on the machine of the browser (for
// example in a remote session): begin prints the consent URLs and keeps their
// state and PKCE verifiers in a file; the user allows each consent, the
// browser fails to load the loopback redirect, and the user copies its URL
// from the address bar; finish reads those URLs and goes on as above.
//
//	provider-probe [flags] begin -n 4 -pending p.json
//	provider-probe [flags] finish -pending p.json -urls urls.txt -delays 30s,2m,5m,6m
//	provider-probe [flags] finish -pending p.json -urls urls.txt -out rt.txt
//
// In paste mode a delay counts from the moment finish starts, so each code is
// older than its delay by the time the user took to paste it: waited_s is a
// lower bound, which only makes a passing V9 stronger.
//
// V3 is observed by hand: with two Google accounts signed in to the browser,
// run code-lifetime -delays 0s with and without -login-hint and note whether
// Google shows its account chooser before the consent.
//
// Consent: with -mock-account the mock approves at once (no browser). Without
// it, the probe prints the consent URL and waits for the provider to redirect
// the browser to -redirect, a loopback address it listens on. Register that
// redirect URI on the test client first.
//
// Never use a production client: the probe holds a refresh token in a file.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type probe struct {
	authorizeURL, tokenURL, revokeURL string
	clientID, secretFile, redirect    string
	scope, extra, mockAccount         string
	loginHint                         string
	hc                                *http.Client
}

func main() {
	p := &probe{}
	provider := flag.String("provider", "google", "google, or mock with -issuer")
	issuer := flag.String("issuer", "https://google-mock.proto.localhost", "base URL of the provider mock")
	caFile := flag.String("ca", "", "extra CA certificate for the provider's TLS (the prototype CA for the mock)")
	resolve := flag.String("resolve", "", "host:port:address, as curl --resolve (the mock behind Caddy on 127.0.0.1)")
	flag.StringVar(&p.clientID, "client-id", "", "OAuth client id")
	flag.StringVar(&p.secretFile, "client-secret-file", "", "file with the client secret")
	flag.StringVar(&p.redirect, "redirect", "http://127.0.0.1:8765/callback", "redirect URI registered on the client (loopback)")
	flag.StringVar(&p.scope, "scope", "openid email", "scopes to request")
	flag.StringVar(&p.loginHint, "login-hint", "", "login_hint on the consent URL (V3: is the account chooser skipped?)")
	flag.StringVar(&p.mockAccount, "mock-account", "", "mock only: approve the consent as this account, without a browser")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: provider-probe [flags] code-lifetime|refresh-token|refresh|revoke [command flags]")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() < 1 || p.clientID == "" || p.secretFile == "" {
		flag.Usage()
		os.Exit(2)
	}
	switch *provider {
	case "google":
		p.authorizeURL = "https://accounts.google.com/o/oauth2/v2/auth"
		p.tokenURL = "https://oauth2.googleapis.com/token"
		p.revokeURL = "https://oauth2.googleapis.com/revoke"
		p.extra = "access_type=offline&prompt=consent"
	case "mock":
		base := strings.TrimSuffix(*issuer, "/")
		p.authorizeURL, p.tokenURL, p.revokeURL = base+"/o/oauth2/v2/auth", base+"/token", base+"/revoke"
		p.extra = "access_type=offline&prompt=consent"
	default:
		fail(fmt.Errorf("unknown provider %q", *provider))
	}
	p.hc = httpClient(*caFile, *resolve)

	cmd, args := flag.Arg(0), flag.Args()[1:]
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	var err error
	switch cmd {
	case "code-lifetime":
		delays := fs.String("delays", "30s,2m,5m,6m", "waits between the redirect and the code exchange")
		_ = fs.Parse(args)
		err = p.codeLifetime(*delays)
	case "refresh-token":
		out := fs.String("out", "", "file for the refresh token (mode 0600)")
		_ = fs.Parse(args)
		err = p.refreshToken(*out)
	case "begin":
		n := fs.Int("n", 1, "number of consent URLs")
		pending := fs.String("pending", "", "file for the state and PKCE verifiers (mode 0600)")
		_ = fs.Parse(args)
		err = p.begin(*n, *pending)
	case "finish":
		pending := fs.String("pending", "", "file written by begin")
		urls := fs.String("urls", "", "file with the redirected URLs, one per line")
		delays := fs.String("delays", "", "code-lifetime: waits before each exchange, in the order of the URLs")
		out := fs.String("out", "", "refresh-token: file for the refresh token of the single URL")
		_ = fs.Parse(args)
		err = p.finish(*pending, *urls, *delays, *out)
	case "refresh", "revoke":
		rtFile := fs.String("rt", "", "file with the refresh token")
		_ = fs.Parse(args)
		rt, rerr := os.ReadFile(*rtFile)
		if rerr != nil {
			fail(rerr)
		}
		if cmd == "refresh" {
			err = p.refresh(strings.TrimSpace(string(rt)))
		} else {
			err = p.revoke(strings.TrimSpace(string(rt)))
		}
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		fail(err)
	}
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "provider-probe:", err)
	os.Exit(1)
}

func emit(v map[string]any) {
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

func httpClient(caFile, resolve string) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pool, err := x509.SystemCertPool()
		if err != nil {
			pool = x509.NewCertPool()
		}
		pem, err := os.ReadFile(caFile)
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			fail(fmt.Errorf("cannot use CA file %s", caFile))
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	if resolve != "" {
		parts := strings.SplitN(resolve, ":", 3)
		if len(parts) != 3 {
			fail(fmt.Errorf("bad -resolve %q", resolve))
		}
		hostport, addr := parts[0]+":"+parts[1], net.JoinHostPort(parts[2], parts[1])
		d := &net.Dialer{Timeout: 10 * time.Second}
		tr.DialContext = func(ctx context.Context, network, a string) (net.Conn, error) {
			if a == hostport {
				a = addr
			}
			return d.DialContext(ctx, network, a)
		}
	}
	return &http.Client{Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func (p *probe) secret() (string, error) {
	b, err := os.ReadFile(p.secretFile)
	return strings.TrimSpace(string(b)), err
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// authorizeRequest builds one consent URL with fresh state and PKCE verifier.
func (p *probe) authorizeRequest() (u, state, verifier string) {
	verifier, state = random(), random()
	sum := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {p.clientID}, "redirect_uri": {p.redirect}, "response_type": {"code"},
		"scope": {p.scope}, "state": {state}, "code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"}}
	if p.loginHint != "" {
		q.Set("login_hint", p.loginHint)
	}
	extra, _ := url.ParseQuery(p.extra)
	for k, v := range extra {
		q[k] = v
	}
	return p.authorizeURL + "?" + q.Encode(), state, verifier
}

// consent runs one authorization and returns the code, its PKCE verifier and
// the time the provider redirected back with it.
func (p *probe) consent() (code, verifier string, at time.Time, err error) {
	u, state, verifier := p.authorizeRequest()
	var back url.Values
	if p.mockAccount != "" {
		res, err := p.hc.Get(u + "&" + url.Values{"mock_account": {p.mockAccount}, "mock_auto": {"1"}}.Encode())
		if err != nil {
			return "", "", time.Time{}, err
		}
		res.Body.Close()
		loc, err := url.Parse(res.Header.Get("Location"))
		if err != nil || res.StatusCode != http.StatusFound {
			return "", "", time.Time{}, fmt.Errorf("mock authorize: %d", res.StatusCode)
		}
		back = loc.Query()
	} else if back, err = p.waitForRedirect(u); err != nil {
		return "", "", time.Time{}, err
	}
	at = time.Now()
	if back.Get("state") != state {
		return "", "", at, errors.New("state mismatch")
	}
	if e := back.Get("error"); e != "" {
		return "", "", at, fmt.Errorf("consent: %s", e)
	}
	return back.Get("code"), verifier, at, nil
}

// waitForRedirect prints the consent URL and serves the loopback redirect URI
// until the browser arrives with the answer.
func (p *probe) waitForRedirect(authorize string) (url.Values, error) {
	ru, err := url.Parse(p.redirect)
	if err != nil || ru.Scheme != "http" || (ru.Hostname() != "127.0.0.1" && ru.Hostname() != "localhost") {
		return nil, errors.New("-redirect must be a loopback http URI")
	}
	ln, err := net.Listen("tcp", ru.Host)
	if err != nil {
		return nil, err
	}
	got := make(chan url.Values, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != ru.Path {
			http.NotFound(w, r)
			return
		}
		fmt.Fprintln(w, "provider-probe: answer received, you can close this tab.")
		select {
		case got <- r.URL.Query():
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	fmt.Fprintf(os.Stderr, "\nOpen this URL in a browser and allow the consent:\n\n  %s\n\n", authorize)
	select {
	case q := <-got:
		return q, nil
	case <-time.After(10 * time.Minute):
		return nil, errors.New("no redirect within 10 minutes")
	}
}

type tokenResult struct {
	Status       int
	Error        string `json:"error"`
	Description  string `json:"error_description"`
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int    `json:"expires_in"`
}

func (p *probe) token(form url.Values) (*tokenResult, error) {
	secret, err := p.secret()
	if err != nil {
		return nil, err
	}
	form.Set("client_id", p.clientID)
	form.Set("client_secret", secret)
	res, err := p.hc.PostForm(p.tokenURL, form)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	tr := &tokenResult{Status: res.StatusCode}
	_ = json.Unmarshal(body, tr)
	return tr, nil
}

// outcome is what the report needs: never a token value.
func outcome(tr *tokenResult) map[string]any {
	o := map[string]any{"status": tr.Status, "ok": tr.Status == 200 && tr.AccessToken != ""}
	if tr.Error != "" {
		o["error"] = tr.Error
	}
	if tr.Description != "" {
		o["error_description"] = tr.Description
	}
	if tr.RefreshToken != "" {
		o["new_refresh_token"] = true
	}
	return o
}

func (p *probe) exchange(code, verifier string) (*tokenResult, error) {
	return p.token(url.Values{"grant_type": {"authorization_code"}, "code": {code},
		"redirect_uri": {p.redirect}, "code_verifier": {verifier}})
}

type pendingConsent struct {
	State    string `json:"state"`
	Verifier string `json:"verifier"`
}

// begin: paste mode, step 1. Print n consent URLs and keep their secrets.
func (p *probe) begin(n int, pending string) error {
	if pending == "" || n < 1 {
		return errors.New("-pending and -n >= 1 are required")
	}
	var list []pendingConsent
	for i := 1; i <= n; i++ {
		u, state, verifier := p.authorizeRequest()
		list = append(list, pendingConsent{state, verifier})
		emit(map[string]any{"check": "begin", "n": i, "url": u})
	}
	b, _ := json.Marshal(list)
	return os.WriteFile(pending, b, 0o600)
}

// finish: paste mode, step 2. Match each pasted URL to its pending consent by
// state, then run code-lifetime (-delays) or refresh-token (-out) on the codes.
func (p *probe) finish(pending, urlsFile, delays, out string) error {
	start := time.Now()
	b, err := os.ReadFile(pending)
	if err != nil {
		return err
	}
	var list []pendingConsent
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	raw, err := os.ReadFile(urlsFile)
	if err != nil {
		return err
	}
	type got struct{ code, verifier string }
	var codes []got
	for _, line := range strings.Fields(string(raw)) {
		u, err := url.Parse(line)
		if err != nil {
			return fmt.Errorf("bad URL %q", line)
		}
		q := u.Query()
		if e := q.Get("error"); e != "" {
			return fmt.Errorf("consent: %s", e)
		}
		verifier := ""
		for _, pc := range list {
			if pc.State == q.Get("state") {
				verifier = pc.Verifier
			}
		}
		if verifier == "" || q.Get("code") == "" {
			return fmt.Errorf("URL %d: no code, or state of no pending consent", len(codes)+1)
		}
		codes = append(codes, got{q.Get("code"), verifier})
	}
	if out != "" {
		if len(codes) != 1 {
			return errors.New("-out takes exactly one URL")
		}
		return p.keepRefreshToken(codes[0].code, codes[0].verifier, out)
	}
	ds := strings.Split(delays, ",")
	if delays == "" || len(ds) != len(codes) {
		return fmt.Errorf("-delays needs one delay per URL (%d)", len(codes))
	}
	for i, d := range ds {
		delay, err := time.ParseDuration(strings.TrimSpace(d))
		if err != nil {
			return err
		}
		time.Sleep(time.Until(start.Add(delay)))
		tr, err := p.exchange(codes[i].code, codes[i].verifier)
		if err != nil {
			return err
		}
		o := outcome(tr)
		o["check"], o["delay"], o["waited_s"] = "code-lifetime", delay.String(), int(time.Since(start).Seconds())
		o["paste"] = true
		emit(o)
		if tr.RefreshToken != "" {
			_ = p.revoke(tr.RefreshToken)
		}
	}
	return nil
}

// codeLifetime: V9. One consent per delay; the code is exchanged after the delay.
func (p *probe) codeLifetime(delays string) error {
	for _, d := range strings.Split(delays, ",") {
		delay, err := time.ParseDuration(strings.TrimSpace(d))
		if err != nil {
			return err
		}
		code, verifier, at, err := p.consent()
		if err != nil {
			return err
		}
		time.Sleep(time.Until(at.Add(delay)))
		tr, err := p.exchange(code, verifier)
		if err != nil {
			return err
		}
		o := outcome(tr)
		o["check"], o["delay"], o["waited_s"] = "code-lifetime", delay.String(), int(time.Since(at).Seconds())
		emit(o)
		if tr.RefreshToken != "" { // do not leave grants behind
			_ = p.revoke(tr.RefreshToken)
		}
	}
	return nil
}

// refreshToken: V14, step 1. Consent once and keep the refresh token.
func (p *probe) refreshToken(out string) error {
	if out == "" {
		return errors.New("-out is required")
	}
	code, verifier, _, err := p.consent()
	if err != nil {
		return err
	}
	return p.keepRefreshToken(code, verifier, out)
}

func (p *probe) keepRefreshToken(code, verifier, out string) error {
	tr, err := p.exchange(code, verifier)
	if err != nil {
		return err
	}
	o := outcome(tr)
	o["check"] = "refresh-token"
	if tr.RefreshToken == "" {
		emit(o)
		return errors.New("no refresh token in the answer")
	}
	if err := os.WriteFile(out, []byte(tr.RefreshToken+"\n"), 0o600); err != nil {
		return err
	}
	o["saved_to"] = out
	emit(o)
	return nil
}

// refresh: V14, the checks. Uses the secret in -client-secret-file.
func (p *probe) refresh(rt string) error {
	tr, err := p.token(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}})
	if err != nil {
		return err
	}
	o := outcome(tr)
	o["check"], o["secret_file"] = "refresh", p.secretFile
	emit(o)
	return nil
}

func (p *probe) revoke(rt string) error {
	res, err := p.hc.PostForm(p.revokeURL, url.Values{"token": {rt}})
	if err != nil {
		return err
	}
	res.Body.Close()
	emit(map[string]any{"check": "revoke", "status": res.StatusCode})
	return nil
}
