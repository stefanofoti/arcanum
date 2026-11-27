package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/stefanofoti/arcanum/arcanum/internal/api"
	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
)

// WP 2.11. api/openapi.yaml is the contract; two things keep it true.
//
//  1. TestOpenAPIListsEveryRoute: the operations of the file are exactly the
//     routes the two listeners serve.
//  2. With ARCANUM_EXCHANGE_LOG=<file> every call that goes through a handler
//     of this package is appended to the file as one JSON line (method, path,
//     query, whether each proof was sent, request body, status, headers,
//     response body). api/check.py then validates every exchange against the
//     file, in another language and with another JSON Schema implementation,
//     and fails on any call or answer the file does not describe. CI runs the
//     whole acceptance suite this way (ci/run.sh api).
//
// No credential is recorded, only whether one was sent.

var exchangeLog struct {
	mu   sync.Mutex
	file *os.File
	path string
}

func exchangeFile() *os.File {
	exchangeLog.mu.Lock()
	defer exchangeLog.mu.Unlock()
	p := os.Getenv("ARCANUM_EXCHANGE_LOG")
	if p == "" {
		return nil
	}
	if exchangeLog.file == nil || exchangeLog.path != p {
		f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			panic(err)
		}
		exchangeLog.file, exchangeLog.path = f, p
	}
	return exchangeLog.file
}

type capture struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (c *capture) WriteHeader(s int) { c.status = s; c.ResponseWriter.WriteHeader(s) }
func (c *capture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.status = 200
	}
	c.body.Write(b)
	return c.ResponseWriter.Write(b)
}

// recording is false while a test feeds the service data it could never have
// written itself (events of an invented type, say): the answers to such a test
// say nothing about the contract.
var recording atomic.Bool

func init() { recording.Store(true) }

// suppressRecording keeps the exchanges of the calling test out of the log.
func suppressRecording(t *testing.T) {
	t.Helper()
	recording.Store(false)
	t.Cleanup(func() { recording.Store(true) })
}

// recorded wraps a handler so that its exchanges are logged, when asked for.
func recorded(h http.Handler) http.Handler {
	if os.Getenv("ARCANUM_EXCHANGE_LOG") == "" {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in []byte
		if r.Body != nil {
			in, _ = io.ReadAll(r.Body)
			r.Body = io.NopCloser(bytes.NewReader(in))
		}
		c := &capture{ResponseWriter: w}
		h.ServeHTTP(c, r)
		if !recording.Load() {
			return
		}
		if c.status == 0 {
			c.status = 200
		}
		hdr := map[string]string{}
		for _, k := range []string{"Content-Type", "Cache-Control", "Retry-After", "Location", "Referrer-Policy"} {
			if v := c.Header().Get(k); v != "" {
				hdr[k] = v
			}
		}
		rec, _ := json.Marshal(map[string]any{
			"method": r.Method, "path": r.URL.Path, "query": r.URL.RawQuery,
			"service_token": strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "),
			"user_token":    r.Header.Get("X-User-Token") != "",
			"request_type":  r.Header.Get("Content-Type"), "request": string(in),
			"status": c.status, "headers": hdr, "response": c.body.String(),
		})
		if f := exchangeFile(); f != nil {
			exchangeLog.mu.Lock()
			_, _ = f.Write(append(rec, '\n'))
			exchangeLog.mu.Unlock()
		}
	})
}

// The operations of api/openapi.yaml are exactly the routes that are served.
func TestOpenAPIListsEveryRoute(t *testing.T) {
	e := newEnv(t)
	raw, err := os.ReadFile("../../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Paths map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var inSpec []string
	for path, item := range doc.Paths {
		for method := range item {
			switch method {
			case "get", "put", "post", "delete", "patch", "head", "options":
				inSpec = append(inSpec, strings.ToUpper(method)+" "+strings.NewReplacer("{id}", "{id}", "{caller}", "{caller}").Replace(path))
			}
		}
	}
	sort.Strings(inSpec)
	routes := api.New(e.svc, nil, e.log, nil).Routes()
	if strings.Join(inSpec, "\n") != strings.Join(routes, "\n") {
		t.Fatalf("api/openapi.yaml and the routes differ.\nin the file:\n  %s\nserved:\n  %s", strings.Join(inSpec, "\n  "), strings.Join(routes, "\n  "))
	}
	if len(routes) != 13 {
		t.Fatalf("%d routes; section 6 has thirteen endpoints", len(routes))
	}
}

// Every endpoint of the caller listener answers a call with no service token
// with 401 invalid_service_token as problem+json (the network is not a proof),
// and the health checks answer on both listeners.
func TestEveryEndpointNeedsAServiceToken(t *testing.T) {
	e := newEnv(t)
	for _, rt := range []struct{ method, path, body string }{
		{"GET", "/v1/integrations", ""}, {"POST", "/v1/connections/authorize", `{"integration":"drive-file","return_url":"` + returnA + `"}`},
		{"POST", "/v1/connections/complete", `{"completion":"cmp_x"}`}, {"POST", "/v1/tokens", `{"integration":"drive-file"}`},
		{"GET", "/v1/connections", ""}, {"GET", "/v1/connections/conn_X", ""}, {"DELETE", "/v1/connections/conn_X", ""},
		{"PUT", "/v1/connections/conn_X/delegations/app1-ingest", `{"integrations":["drive-file"]}`},
		{"DELETE", "/v1/connections/conn_X/delegations/app1-ingest", ""}, {"GET", "/v1/events", ""},
	} {
		rec := e.raw(e.callers, call{}, rt.method, rt.path, rt.body)
		if rec.Code != 401 || !strings.Contains(rec.Body.String(), `"code":"invalid_service_token"`) || rec.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s %s: %d %s", rt.method, rt.path, rec.Code, rec.Body.String())
		}
	}
	for _, h := range []http.Handler{e.callers, e.public} {
		for path, want := range map[string]string{"/healthz": `"status":"ok"`, "/readyz": `"status":"ready"`} {
			if rec := e.raw(h, call{}, "GET", path, ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), want) {
				t.Errorf("%s: %d %s", path, rec.Code, rec.Body.String())
			}
		}
	}
	// Not ready: the database does not answer.
	down := recorded(api.New(e.svc, auth.NewVerifier(e.cfg, nil), e.log, func(context.Context) error { return errors.New("down") }).Callers())
	if rec := e.raw(down, call{}, "GET", "/readyz", ""); rec.Code != 503 || !strings.Contains(rec.Body.String(), `"status":"not_ready"`) {
		t.Errorf("not ready: %d %s", rec.Code, rec.Body.String())
	}
}

// Design section 6.9, the synchronous upload, end to end against the service:
// case B (no connection: 409 with the consent URL), the consent and the return
// URL handler that calls complete, then case A (200 with a token the provider
// accepts). Every answer is also validated against api/openapi.yaml by CI.
func TestSection69SynchronousUpload(t *testing.T) {
	e := newEnv(t)
	c := anna(e)
	upload := map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}, "return_url": returnA}

	// Step 2 and case B: the backend asks for a token; there is no connection.
	r := e.do(c, "POST", "/v1/tokens", upload)
	if r.Status != 409 || r.str("code") != "connection_required" || r.str("authorize_url") == "" || r.str("integration") != "drive-file" {
		t.Fatalf("case B: %d %s", r.Status, r.Raw)
	}
	// Step 4: it hands the SPA the same code and URL. The SPA sends the browser there;
	// after consent the browser returns to the return URL with a completion code.
	loc := e.consent(r.str("authorize_url"), "anna@gmail.test", nil)
	if !strings.HasPrefix(loc, returnA+"?completion=cmp_") {
		t.Fatalf("return URL: %s", loc)
	}
	// Step 5: the backend that serves the return URL calls complete with the user JWT.
	done := e.do(c, "POST", "/v1/connections/complete", map[string]string{"completion": completionOf(t, loc)})
	if done.Status != 200 || done.str("status") != "active" {
		t.Fatalf("complete: %d %s", done.Status, done.Raw)
	}
	// Step 6, case A: the SPA repeats POST /files; the backend gets a token and uploads.
	r = e.do(c, "POST", "/v1/tokens", upload)
	if r.Status != 200 || r.str("token_type") != "Bearer" || r.str("connection_id") != done.str("id") {
		t.Fatalf("case A: %d %s", r.Status, r.Raw)
	}
	if !e.mock.AccessTokenValid(r.str("access_token")) {
		t.Fatal("the token is not one the provider accepts: the upload would fail")
	}
	// A second upload takes the cached token: no second call to the provider.
	before := e.mock.Stats().Refreshes
	if r2 := e.do(c, "POST", "/v1/tokens", upload); r2.Status != 200 || r2.str("access_token") != r.str("access_token") || e.mock.Stats().Refreshes != before {
		t.Fatalf("second upload: %d %s", r2.Status, r2.Raw)
	}
}
