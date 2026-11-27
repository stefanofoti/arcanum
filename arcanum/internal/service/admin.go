package service

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// The operator commands of section 4.8. They run inside the service, so
// encryption, the refresh lease, events and audit apply as for API calls.
// Every command that changes something is audited with action admin.<command>,
// the actor and the reason. No result carries a token.

const adminPrefix = "admin:"

// pauseCache is how long a process may use the pauses it read; a pause set by
// this process takes effect at once.
const pauseCache = time.Second

type pauseState struct {
	mu      sync.Mutex
	at      time.Time
	pauses  []store.Pause
	present bool
}

// CheckOperator validates --actor and --reason: present, short, printable.
func CheckOperator(actor, reason string) error {
	for name, v := range map[string]string{"actor": actor, "reason": reason} {
		v = strings.TrimSpace(v)
		if v == "" {
			return Invalid(name + " is required")
		}
		if len(v) > 200 || strings.IndexFunc(v, func(r rune) bool { return unicode.IsControl(r) }) >= 0 {
			return Invalid(name + " must be at most 200 printable characters")
		}
	}
	return nil
}

func (s *Service) auditAdmin(ctx context.Context, actor, command, connID, scope, outcome, reason string) {
	s.audit(ctx, store.Audit{Caller: adminPrefix + actor, ConnectionID: connID, Action: "admin." + command,
		Outcome: outcome, Reason: reason + scopeSuffix(scope)})
}

func scopeSuffix(scope string) string {
	if scope == "" {
		return ""
	}
	return " [" + scope + "]"
}

// --- release pauses -----------------------------------------------------------

// PauseView is a release pause as the operator sees it.
type PauseView struct {
	Scope  string    `json:"scope"` // "instance" or "caller:<id>"
	Actor  string    `json:"actor"`
	Reason string    `json:"reason"`
	Since  time.Time `json:"since"`
}

func pauseView(p store.Pause) PauseView {
	scope := "instance"
	if p.Caller != "" {
		scope = "caller:" + p.Caller
	}
	return PauseView{Scope: scope, Actor: p.Actor, Reason: p.Reason, Since: p.CreatedAt.UTC()}
}

// paused returns the pause that stops a caller, if any: the whole instance
// first, then the caller's own.
func (s *Service) paused(ctx context.Context, caller string) (*store.Pause, error) {
	ps, err := s.pausesCached(ctx)
	if err != nil {
		return nil, err
	}
	var own *store.Pause
	for i := range ps {
		switch ps[i].Caller {
		case "":
			return &ps[i], nil
		case caller:
			own = &ps[i]
		}
	}
	return own, nil
}

func (s *Service) pausesCached(ctx context.Context) ([]store.Pause, error) {
	s.pauseSt.mu.Lock()
	defer s.pauseSt.mu.Unlock()
	if s.pauseSt.present && time.Since(s.pauseSt.at) < pauseCache {
		return s.pauseSt.pauses, nil
	}
	ps, err := s.st.Repo().Pauses(ctx)
	if err != nil {
		return nil, err
	}
	s.pauseSt.pauses, s.pauseSt.at, s.pauseSt.present = ps, time.Now(), true
	return ps, nil
}

func (s *Service) forgetPauses() {
	s.pauseSt.mu.Lock()
	s.pauseSt.present = false
	s.pauseSt.mu.Unlock()
}

// Pauses lists the active release pauses.
func (s *Service) Pauses(ctx context.Context) ([]PauseView, error) {
	ps, err := s.st.Repo().Pauses(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PauseView, 0, len(ps))
	for _, p := range ps {
		out = append(out, pauseView(p))
	}
	return out, nil
}

func (s *Service) checkScope(caller string) error {
	if caller == "" {
		return nil
	}
	if _, ok := s.cfg.Caller(caller); !ok {
		return Invalid(fmt.Sprintf("caller %q is not configured", caller))
	}
	return nil
}

// PauseRelease stops token release for the whole instance (caller empty) or
// for one caller: POST /tokens answers 503 release_paused, every other
// endpoint keeps working. It reports whether the pause is new.
func (s *Service) PauseRelease(ctx context.Context, caller, actor, reason string) (bool, error) {
	if err := CheckOperator(actor, reason); err != nil {
		return false, err
	}
	if err := s.checkScope(caller); err != nil {
		return false, err
	}
	created, err := s.st.Repo().SetPause(ctx, caller, actor, reason)
	if err != nil {
		return false, err
	}
	s.forgetPauses()
	out := "success"
	if !created {
		out = "unchanged"
	}
	s.auditAdmin(ctx, actor, "release.pause", "", pauseView(store.Pause{Caller: caller}).Scope, out, reason)
	return created, nil
}

// ResumeRelease removes a pause. A resume with no caller removes the pause of
// the whole instance only: the pauses of single callers stay until they are
// resumed one by one. It reports whether there was a pause.
func (s *Service) ResumeRelease(ctx context.Context, caller, actor, reason string) (bool, error) {
	if err := CheckOperator(actor, reason); err != nil {
		return false, err
	}
	if err := s.checkScope(caller); err != nil {
		return false, err
	}
	was, err := s.st.Repo().ClearPause(ctx, caller)
	if err != nil {
		return false, err
	}
	s.forgetPauses()
	out := "success"
	if !was {
		out = "unchanged"
	}
	s.auditAdmin(ctx, actor, "release.resume", "", pauseView(store.Pause{Caller: caller}).Scope, out, reason)
	return was, nil
}

// --- connections revoke -------------------------------------------------------

// AdminRevoke revokes a connection at the provider, deletes it with its
// encrypted data and records connection.revoked with reason admin.
func (s *Service) AdminRevoke(ctx context.Context, id, actor, reason string) error {
	if err := CheckOperator(actor, reason); err != nil {
		return err
	}
	conn, err := s.st.Repo().Connection(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		s.auditAdmin(ctx, actor, "connections.revoke", id, "", "denied", reason)
		return Err("connection_not_found")
	}
	if err != nil {
		return err
	}
	if err := s.revoke(ctx, conn, "admin", adminPrefix+actor); err != nil {
		return err
	}
	s.auditAdmin(ctx, actor, "connections.revoke", id, "", "success", reason)
	return nil
}

// --- sync run -----------------------------------------------------------------

// SyncResult says when the Keycloak checks last completed.
type SyncResult struct {
	LastDisabledCheck time.Time `json:"last_disabled_check"`
	LastFullCheck     time.Time `json:"last_full_check"`
}

// RunSync runs the Keycloak user-state checks of section 4.3a now, both the
// disabled-users check and the per-owner one, and says when they completed.
func (s *Service) RunSync(ctx context.Context, actor, reason string) (*SyncResult, error) {
	if err := CheckOperator(actor, reason); err != nil {
		return nil, err
	}
	if err := s.Sync(ctx, true); err != nil {
		s.auditAdmin(ctx, actor, "sync.run", "", "", "failed", reason)
		return nil, fmt.Errorf("keycloak sync: %w", err)
	}
	s.auditAdmin(ctx, actor, "sync.run", "", "", "success", reason)
	d, f, err := s.st.Repo().SyncTimes(ctx)
	if err != nil {
		return nil, err
	}
	return &SyncResult{LastDisabledCheck: d.UTC(), LastFullCheck: f.UTC()}, nil
}

// --- keys status --------------------------------------------------------------

// KeyRows is the number of rows under one master-key version.
type KeyRows struct {
	Version int `json:"version"`
	Rows    int `json:"rows"`
}

// KeysStatus is the progress of a master-key rotation (section 4.7).
type KeysStatus struct {
	Active   int       `json:"active_master_key"`
	Loaded   []int     `json:"loaded_versions"`
	Versions []KeyRows `json:"rows_per_version"`
	Pending  int       `json:"rows_to_rewrap"` // rows not on the active version
}

// KeysStatus reads the rows per master-key version.
func (s *Service) KeysStatus(ctx context.Context) (*KeysStatus, error) {
	counts, err := s.KeyStatus(ctx)
	if err != nil {
		return nil, err
	}
	out := &KeysStatus{Active: s.keys.ActiveVersion()}
	for _, k := range s.cfg.Keys.MasterKeys {
		out.Loaded = append(out.Loaded, k.Version)
	}
	sort.Ints(out.Loaded)
	for v, n := range counts {
		out.Versions = append(out.Versions, KeyRows{Version: v, Rows: n})
		if v != out.Active {
			out.Pending += n
		}
	}
	sort.Slice(out.Versions, func(i, j int) bool { return out.Versions[i].Version < out.Versions[j].Version })
	return out, nil
}
