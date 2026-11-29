// Package api is the HTTP layer of the contract of design section 6.
//
// Two handlers: Public serves the OAuth callback and health checks, the only
// paths routed from outside the instance; Callers serves the caller API on
// the instance's internal network (R24).
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"math"
	"net/http"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

// Readiness reports whether the service can serve (database, keys).
type Readiness func(ctx context.Context) error

// API holds the handlers' dependencies.
type API struct {
	svc   *service.Service
	ver   *auth.Verifier
	log   *slog.Logger
	ready Readiness
}

// New returns the API.
func New(svc *service.Service, ver *auth.Verifier, log *slog.Logger, ready Readiness) *API {
	return &API{svc: svc, ver: ver, log: log, ready: ready}
}

// router is a ServeMux that remembers the patterns registered on it, so that
// the contract test can compare them with api/openapi.yaml.
type router struct {
	*http.ServeMux
	patterns []string
}

func newRouter() *router { return &router{ServeMux: http.NewServeMux()} }

func (r *router) Handle(pattern string, h http.Handler) {
	r.patterns = append(r.patterns, pattern)
	r.ServeMux.Handle(pattern, h)
}

func (r *router) HandleFunc(pattern string, f func(http.ResponseWriter, *http.Request)) {
	r.Handle(pattern, http.HandlerFunc(f))
}

// Public is the handler of the public listener.
func (a *API) Public() http.Handler {
	return a.recovered(a.publicRouter().ServeMux, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(500)
		_ = callbackPage.Execute(w, "Something went wrong.")
	})
}

// recovered answers a panic of a handler with a 500 and logs it with the
// path, instead of leaving net/http to drop the connection with no answer.
// It is a last defence: a panic is a bug to fix. Headers are not logged:
// they carry the tokens.
func (a *API) recovered(next http.Handler, answer func(http.ResponseWriter, *http.Request)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			p := recover()
			if p == nil {
				return
			}
			if p == http.ErrAbortHandler {
				panic(p)
			}
			a.log.Error("handler panicked", "method", r.Method, "path", r.URL.Path,
				"panic", fmt.Sprint(p), "stack", string(debug.Stack()))
			answer(w, r)
		}()
		next.ServeHTTP(w, r)
	})
}

func (a *API) publicRouter() *router {
	mux := newRouter()
	mux.HandleFunc("GET /v1/oauth/callback", a.callback)
	a.health(mux)
	return mux
}

// Routes lists every "METHOD /path" the two listeners serve, sorted, without
// repeats: the endpoints of design section 6.
func (a *API) Routes() []string {
	set := map[string]bool{}
	for _, p := range append(a.publicRouter().patterns, a.callersRouter().patterns...) {
		set[p] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Callers is the handler of the internal listener.
func (a *API) Callers() http.Handler {
	return a.recovered(a.limited(a.callersRouter().ServeMux), func(w http.ResponseWriter, r *http.Request) {
		a.writeError(w, r, errors.New("handler panicked"))
	})
}

func (a *API) callersRouter() *router {
	mux := newRouter()
	mux.Handle("POST /v1/connections/authorize", a.caller(a.authorize))
	mux.Handle("POST /v1/connections/complete", a.caller(a.complete))
	mux.Handle("POST /v1/tokens", a.caller(a.tokens))
	mux.Handle("GET /v1/integrations", a.caller(a.integrations))
	mux.Handle("GET /v1/connections", a.caller(a.connections))
	mux.Handle("GET /v1/connections/{id}", a.caller(a.connection))
	mux.Handle("PUT /v1/connections/{id}/delegations/{caller}", a.caller(a.putDelegation))
	mux.Handle("DELETE /v1/connections/{id}/delegations/{caller}", a.caller(a.deleteDelegation))
	mux.Handle("DELETE /v1/connections/{id}", a.caller(a.revoke))
	mux.Handle("GET /v1/events", a.caller(a.events))
	a.health(mux)
	return mux
}

// limited applies the per-process limit (OP4) to every call but the health
// checks, before authentication: a flood is stopped at the cheapest point.
func (a *API) limited(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
			if err := a.svc.AllowRequest(); err != nil {
				a.writeError(w, r, err)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (a *API) health(mux *router) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if err := a.ready(ctx); err != nil {
			a.log.Warn("not ready", "err", err)
			writeJSON(w, 503, map[string]string{"status": "not_ready"})
			return
		}
		writeJSON(w, 200, map[string]string{"status": "ready"})
	})
}

// request is an authenticated caller request.
type request struct {
	*http.Request
	caller *auth.Caller
	user   *auth.User // nil without X-User-Token
}

type callerHandler func(w http.ResponseWriter, r *request) error

// caller authenticates the call (section 6.2): caller from the service
// token, optional user JWT. The network is never the proof of who calls.
func (a *API) caller(h callerHandler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := func() error {
			raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			if !ok || raw == "" {
				return a.authErr(auth.ErrServiceToken, "no bearer token")
			}
			c, err := a.ver.ServiceToken(r.Context(), raw)
			if err != nil {
				return a.authErr(err, "")
			}
			req := &request{Request: r, caller: c}
			if ut := r.Header.Get("X-User-Token"); ut != "" {
				u, err := a.ver.UserToken(r.Context(), c, ut)
				if errors.Is(err, auth.ErrImpersonation) {
					a.svc.AuditDenied(r.Context(), c.Def.ID, u.Sub, actionOf(r), "impersonation_not_allowed")
				}
				if err != nil {
					return a.authErr(err, "")
				}
				req.user = u
			}
			return h(w, req)
		}()
		if err != nil {
			a.writeError(w, r, err)
		}
	})
}

func (a *API) authErr(err error, detail string) error {
	a.log.Info("authentication refused", "err", err, "detail", detail)
	switch {
	case errors.Is(err, auth.ErrImpersonation):
		return service.Err("impersonation_not_allowed")
	case errors.Is(err, auth.ErrUserToken):
		return service.Err("invalid_user_token")
	default:
		return service.Err("invalid_service_token")
	}
}

func (a *API) authorize(w http.ResponseWriter, r *request) error {
	var body service.AuthorizeRequest
	if err := decode(r.Request, &body); err != nil {
		return err
	}
	resp, err := a.svc.Authorize(r.Context(), r.caller, r.user, body)
	if err != nil {
		return err
	}
	writeJSON(w, 200, resp)
	return nil
}

func (a *API) complete(w http.ResponseWriter, r *request) error {
	var body struct {
		Completion string `json:"completion"`
	}
	if err := decode(r.Request, &body); err != nil {
		return err
	}
	resp, err := a.svc.Complete(r.Context(), r.caller, r.user, body.Completion)
	if err != nil {
		return err
	}
	writeJSON(w, 200, resp)
	return nil
}

func (a *API) tokens(w http.ResponseWriter, r *request) error {
	var body service.TokenRequest
	if err := decode(r.Request, &body); err != nil {
		return err
	}
	resp, err := a.svc.Token(r.Context(), r.caller, r.user, body)
	if err != nil {
		return err
	}
	writeJSON(w, 200, resp)
	return nil
}

func (a *API) connection(w http.ResponseWriter, r *request) error {
	resp, err := a.svc.Connection(r.Context(), r.caller, r.PathValue("id"))
	if err != nil {
		return err
	}
	writeJSON(w, 200, resp)
	return nil
}

func (a *API) integrations(w http.ResponseWriter, r *request) error {
	writeJSON(w, 200, map[string]any{"integrations": a.svc.Integrations(r.caller)})
	return nil
}

func (a *API) connections(w http.ResponseWriter, r *request) error {
	q := r.URL.Query()
	req := service.ListRequest{OwnerType: q.Get("owner_type"), OwnerID: q.Get("owner_id"),
		Integration: q.Get("integration"), After: q.Get("after")}
	if l := q.Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil {
			return service.Invalid("limit must be a number")
		}
		req.Limit = n
	}
	resp, err := a.svc.Connections(r.Context(), r.caller, req)
	if err != nil {
		return err
	}
	writeJSON(w, 200, resp)
	return nil
}

func (a *API) putDelegation(w http.ResponseWriter, r *request) error {
	var body service.DelegationRequestBody
	if err := decode(r.Request, &body); err != nil {
		return err
	}
	resp, err := a.svc.PutDelegation(r.Context(), r.caller, r.user, r.PathValue("id"), r.PathValue("caller"), body)
	if err != nil {
		return err
	}
	writeJSON(w, 200, resp)
	return nil
}

func (a *API) deleteDelegation(w http.ResponseWriter, r *request) error {
	if err := a.svc.DeleteDelegation(r.Context(), r.caller, r.user, r.PathValue("id"), r.PathValue("caller")); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) revoke(w http.ResponseWriter, r *request) error {
	if err := a.svc.Revoke(r.Context(), r.caller, r.user, r.PathValue("id")); err != nil {
		return err
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
	return nil
}

func (a *API) events(w http.ResponseWriter, r *request) error {
	limit := 0
	if l := r.URL.Query().Get("limit"); l != "" {
		n, err := strconv.Atoi(l)
		if err != nil || n < 1 { // an explicit 0 is out of range, not "use the default"
			return service.Invalid("limit must be between 1 and 100")
		}
		limit = n
	}
	resp, err := a.svc.Events(r.Context(), r.caller, r.URL.Query().Get("after"), limit)
	if err != nil {
		return err
	}
	writeJSON(w, 200, resp)
	return nil
}

// actionOf names the audited action of a refused request.
func actionOf(r *http.Request) string {
	switch r.URL.Path {
	case "/v1/tokens":
		return "token.release"
	case "/v1/connections/complete":
		return "connection.complete"
	case "/v1/connections/authorize":
		return "connection.authorize"
	}
	return "request"
}

var callbackPage = template.Must(template.New("p").Parse(`<!doctype html>
<html><head><meta charset="utf-8"><title>Connection</title></head>
<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem">
<h1>Connection not completed</h1><p>{{.}}</p><p>Go back to the application and start again.</p>
</body></html>`))

// callback is the redirect URI of the instance (section 6.4).
func (a *API) callback(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	// The only route a browser reaches (through the edge, over HTTPS): the page is static text, so nothing may load, frame
	// or be sniffed (penetration test of 25 November 2026, L-01). The inline style is the page's only style.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	loc, err := a.svc.Callback(r.Context(), r.URL.Query())
	var ce *service.CallbackError
	switch {
	case errors.As(err, &ce):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(400)
		_ = callbackPage.Execute(w, ce.Message)
	case err != nil:
		a.log.Error("callback", "err", err)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(500)
		_ = callbackPage.Execute(w, "Something went wrong.")
	default:
		http.Redirect(w, r, loc, http.StatusFound)
	}
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return service.Invalid("invalid JSON body")
	}
	return nil
}

func (a *API) writeError(w http.ResponseWriter, r *http.Request, err error) {
	var e *service.Error
	if !errors.As(err, &e) {
		a.log.Error("request failed", "path", r.URL.Path, "err", err)
		e = &service.Error{Status: 500, Code: "internal_error", Title: "Internal error"}
	}
	doc := map[string]any{
		"type":   "https://arcanum.example.ch/errors/" + e.Code,
		"title":  e.Title,
		"status": e.Status,
		"code":   e.Code,
	}
	for k, v := range e.Extra {
		doc[k] = v
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	if e.Status == 429 {
		w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(e.RetryAfter.Seconds())))))
	}
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(doc)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store") // section 6.1
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
