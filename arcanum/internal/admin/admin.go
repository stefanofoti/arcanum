// Package admin is the operator interface of design section 4.8 (R20): a
// Unix socket inside the container and the client of the `arcanum admin`
// command. The socket never listens on a network port; whoever can run a
// command in the container can use it, so admin access equals SSH access to
// the instance's host.
//
// This package holds the transport, the handler of the commands of section
// 4.8 and the client that the `arcanum admin` command runs (cli.go). Each
// command that changes something carries --actor and --reason, which the
// service checks and writes to the audit log. No result carries a token.
package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/service"
)

// DefaultSocket is where the service listens inside its container.
const DefaultSocket = "/run/arcanum/admin.sock"

// Status is the answer of the status command. It names no secret.
type Status struct {
	Version         string `json:"version"`
	Issuer          string `json:"issuer"`
	ActiveMasterKey int    `json:"active_master_key"`
	MasterKeys      []int  `json:"master_key_versions"`
}

// Ops is what the commands do; the service implements it.
type Ops interface {
	AdminRevoke(ctx context.Context, id, actor, reason string) error
	PauseRelease(ctx context.Context, caller, actor, reason string) (bool, error)
	ResumeRelease(ctx context.Context, caller, actor, reason string) (bool, error)
	Pauses(ctx context.Context) ([]service.PauseView, error)
	RunSync(ctx context.Context, actor, reason string) (*service.SyncResult, error)
	KeysStatus(ctx context.Context) (*service.KeysStatus, error)
}

// operator is the body of a command that changes something.
type operator struct {
	Actor  string `json:"actor"`
	Reason string `json:"reason"`
}

type scoped struct {
	operator
	Caller string `json:"caller"`
}

// errorBody is how a refused command answers.
type errorBody struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	var e *service.Error
	if errors.As(err, &e) {
		d, _ := e.Extra["detail"].(string)
		reply(w, e.Status, errorBody{Code: e.Code, Detail: d})
		return
	}
	reply(w, http.StatusInternalServerError, errorBody{Code: "internal_error", Detail: err.Error()})
}

func read(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 16<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return service.Invalid("invalid body")
	}
	return nil
}

// Handler serves the admin commands.
func Handler(status func() Status, ops Ops) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, status())
	})
	mux.HandleFunc("GET /v1/keys", func(w http.ResponseWriter, r *http.Request) {
		k, err := ops.KeysStatus(r.Context())
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, k)
	})
	mux.HandleFunc("GET /v1/release", func(w http.ResponseWriter, r *http.Request) {
		p, err := ops.Pauses(r.Context())
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"pauses": p})
	})
	pauseResume := func(pause bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			var b scoped
			if err := read(r, &b); err != nil {
				fail(w, err)
				return
			}
			var changed bool
			var err error
			if pause {
				changed, err = ops.PauseRelease(r.Context(), b.Caller, b.Actor, b.Reason)
			} else {
				changed, err = ops.ResumeRelease(r.Context(), b.Caller, b.Actor, b.Reason)
			}
			if err != nil {
				fail(w, err)
				return
			}
			p, err := ops.Pauses(r.Context())
			if err != nil {
				fail(w, err)
				return
			}
			reply(w, 200, map[string]any{"changed": changed, "pauses": p})
		}
	}
	mux.HandleFunc("POST /v1/release/pause", pauseResume(true))
	mux.HandleFunc("POST /v1/release/resume", pauseResume(false))
	mux.HandleFunc("POST /v1/connections/{id}/revoke", func(w http.ResponseWriter, r *http.Request) {
		var b operator
		if err := read(r, &b); err != nil {
			fail(w, err)
			return
		}
		if err := ops.AdminRevoke(r.Context(), r.PathValue("id"), b.Actor, b.Reason); err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"revoked": r.PathValue("id")})
	})
	mux.HandleFunc("POST /v1/sync/run", func(w http.ResponseWriter, r *http.Request) {
		var b operator
		if err := read(r, &b); err != nil {
			fail(w, err)
			return
		}
		res, err := ops.RunSync(r.Context(), b.Actor, b.Reason)
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, res)
	})
	return mux
}

// Listen creates the socket with mode 0600 and returns its listener. A
// socket left by a crashed process is replaced; any other file at the path is
// an error.
func Listen(path string) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("admin socket: %w", err)
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("admin socket: %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("admin socket: %w", err)
		}
	}
	// A restrictive umask closes the window between bind and chmod.
	old := umask(0o177)
	l, err := net.Listen("unix", path)
	umask(old)
	if err != nil {
		return nil, fmt.Errorf("admin socket: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = l.Close()
		return nil, fmt.Errorf("admin socket: %w", err)
	}
	return l, nil
}

// Client calls the admin socket.
type Client struct{ Socket string }

func (c Client) http() *http.Client {
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", c.Socket)
		}},
	}
}

// call sends a command and decodes the answer into out (if not nil). A
// refused command comes back as an *Refused.
func (c Client) call(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, "http://admin"+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http().Do(req)
	if err != nil {
		return fmt.Errorf("admin socket %s: %w (is the service running in this container?)", c.Socket, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		var eb errorBody
		_ = json.NewDecoder(io.LimitReader(resp.Body, 16<<10)).Decode(&eb)
		return &Refused{Status: resp.StatusCode, Code: eb.Code, Detail: eb.Detail}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Refused is a command the service refused.
type Refused struct {
	Status int
	Code   string
	Detail string
}

func (r *Refused) Error() string {
	if r.Detail != "" {
		return r.Code + ": " + r.Detail
	}
	if r.Code != "" {
		return r.Code
	}
	return fmt.Sprintf("status %d", r.Status)
}

// Status runs the status command.
func (c Client) Status(ctx context.Context) (*Status, error) {
	var s Status
	if err := c.call(ctx, http.MethodGet, "/v1/status", nil, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

// Keys runs `keys status`.
func (c Client) Keys(ctx context.Context) (*service.KeysStatus, error) {
	var k service.KeysStatus
	return &k, c.call(ctx, http.MethodGet, "/v1/keys", nil, &k)
}

// PauseResult is the answer of release pause and resume.
type PauseResult struct {
	Changed bool                `json:"changed"`
	Pauses  []service.PauseView `json:"pauses"`
}

// Release runs `release status`.
func (c Client) Release(ctx context.Context) ([]service.PauseView, error) {
	var out struct {
		Pauses []service.PauseView `json:"pauses"`
	}
	return out.Pauses, c.call(ctx, http.MethodGet, "/v1/release", nil, &out)
}

// Pause runs `release pause`.
func (c Client) Pause(ctx context.Context, caller, actor, reason string) (*PauseResult, error) {
	var r PauseResult
	return &r, c.call(ctx, http.MethodPost, "/v1/release/pause", scoped{operator{actor, reason}, caller}, &r)
}

// Resume runs `release resume`.
func (c Client) Resume(ctx context.Context, caller, actor, reason string) (*PauseResult, error) {
	var r PauseResult
	return &r, c.call(ctx, http.MethodPost, "/v1/release/resume", scoped{operator{actor, reason}, caller}, &r)
}

// Revoke runs `connections revoke`.
func (c Client) Revoke(ctx context.Context, id, actor, reason string) error {
	return c.call(ctx, http.MethodPost, "/v1/connections/"+url.PathEscape(id)+"/revoke", operator{actor, reason}, nil)
}

// SyncRun runs `sync run`.
func (c Client) SyncRun(ctx context.Context, actor, reason string) (*service.SyncResult, error) {
	var r service.SyncResult
	return &r, c.call(ctx, http.MethodPost, "/v1/sync/run", operator{actor, reason}, &r)
}
