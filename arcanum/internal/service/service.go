// Package service implements the connection flows of design section 5 behind
// the contract of section 6: authorize, OAuth callback, complete, tokens.
package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"runtime/debug"
	"slices"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/config"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/keycloak"
	"github.com/stefanofoti/arcanum/arcanum/internal/metrics"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// Timings of the design.
const (
	StateTTL           = 10 * time.Minute // pending state (section 6.3)
	CompletionTTL      = 5 * time.Minute  // awaiting completion (R1)
	ReuseMinLeft       = 5 * time.Minute  // R12
	MaxPendingStates   = 10               // per (caller, user), R12
	DefaultMinTTL      = 5 * time.Minute  // section 6.5
	MaxMinTTL          = 30 * time.Minute // cap on min_ttl_seconds (OP4)
	LeaseDuration      = 30 * time.Second // section 5.4
	LeasePollInterval  = 200 * time.Millisecond
	KeepAliveAfter     = 24 * time.Hour // a connection not refreshed for this long is refreshed (section 5.4)
	KeepAliveRetry     = time.Hour      // after a failed attempt, not again before this
	KeepAliveBatch     = 50             // connections per round; rounds run every minute
	refreshWorkTimeout = 2 * LeaseDuration
	EventSettle        = 5 * time.Second // section 6.8
	EventRetention     = 7 * 24 * time.Hour
)

// Service holds the dependencies of the flows.
type Service struct {
	cfg      *config.Config
	st       *store.Store
	keys     *crypto.Keyring
	adapters map[string]provider.Adapter // by OAuth client id
	log      *slog.Logger
	sf       singleflight.Group

	lim     *limits
	metrics *metrics.Registry
	pauseSt pauseState

	keepAliveMu    sync.Mutex
	keepAliveTried map[string]time.Time // connection id: last attempt, to space out the retries

	// LeasePoll can be shortened by tests.
	LeasePoll time.Duration
	// EventSettle is the age below which GET /events does not return an
	// event (section 6.8). It must exceed the 2-second transaction limit.
	EventSettle time.Duration
	// KeepAlive is the age of the last refresh after which the keep-alive
	// refreshes a connection (section 5.4); tests shorten it.
	KeepAlive time.Duration

	kc *keycloak.Client // user-state sync, section 4.3a
}

// New returns a service.
func New(cfg *config.Config, st *store.Store, keys *crypto.Keyring, adapters map[string]provider.Adapter, log *slog.Logger) *Service {
	own := make(map[string]provider.Adapter, len(adapters)) // the limit wraps them; the caller's map stays as it is
	for k, v := range adapters {
		own[k] = v
	}
	s := &Service{cfg: cfg, st: st, keys: keys, adapters: own, log: log,
		LeasePoll: LeasePollInterval, EventSettle: EventSettle, KeepAlive: KeepAliveAfter,
		keepAliveTried: map[string]time.Time{}}
	s.initLimits()
	s.initMetrics()
	return s
}

// configActor is recorded in the audit log for changes Arcanum makes because
// of its own configuration.
const configActor = "arcanum:config"

// adapter returns the adapter of an OAuth client. A connection or a pending
// consent can name a client that is no longer in the configuration (renamed
// or removed); that is oauth_client_not_configured, never a nil adapter.
func (s *Service) adapter(oauthClient string) (provider.Adapter, error) {
	if a := s.adapters[oauthClient]; a != nil {
		return a, nil
	}
	return nil, Err(store.ReasonClientNotConfigured)
}

// configuredClients lists the OAuth clients that have an adapter.
func (s *Service) configuredClients() []string {
	out := make([]string, 0, len(s.adapters))
	for id, a := range s.adapters {
		if a != nil {
			out = append(out, id)
		}
	}
	slices.Sort(out)
	return out
}

// Owner is the owner of a connection in requests and responses.
type Owner struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

// --- POST /connections/authorize -------------------------------------------

// AuthorizeRequest is the body of POST /connections/authorize.
type AuthorizeRequest struct {
	Integration string                    `json:"integration"`
	Owner       Owner                     `json:"owner"`
	ReturnURL   string                    `json:"return_url"`
	Delegations []store.DelegationRequest `json:"delegations"`
}

// AuthorizeResponse is its answer.
type AuthorizeResponse struct {
	AuthorizeURL string    `json:"authorize_url"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// Authorize returns a consent URL (section 6.3).
func (s *Service) Authorize(ctx context.Context, c *auth.Caller, u *auth.User, req AuthorizeRequest) (*AuthorizeResponse, error) {
	if u == nil {
		return nil, Err("invalid_user_token")
	}
	in, err := s.integrationFor(c, req.Integration, req.Owner)
	if err != nil {
		return nil, err
	}
	if req.Owner.ID != "" && req.Owner.ID != u.Sub {
		return nil, Err("owner_mismatch")
	}
	if !s.returnURLAllowed(c, req.ReturnURL) {
		return nil, Err("return_url_not_allowed")
	}
	if err := s.checkDelegations(c, in.OAuthClient, req.Delegations); err != nil {
		return nil, err
	}
	repo := s.st.Repo()
	hint := u.Email // first connection: the account the user signed in with, if any (section 5.2, V3)
	existing, err := repo.ConnectionByOwner(ctx, "user", u.Sub, in.OAuthClient)
	switch {
	case err == nil && existing.Status == "suspended":
		return nil, s.statusErr(existing)
	case err == nil:
		hint = existing.ExternalEmail // re-authorize the same account
	case !errors.Is(err, store.ErrNotFound):
		return nil, err
	}
	n, err := repo.CountPendingStates(ctx, c.Def.ID, u.Sub)
	if err != nil {
		return nil, err
	}
	if n >= MaxPendingStates {
		s.metrics.Inc("arcanum_rate_limited_total", "limit", "pending_states", "caller", c.Def.ID)
		e := Err("rate_limited").With("limit", "pending_states")
		e.RetryAfter = StateTTL // the oldest pending state expires within this
		return nil, e
	}
	if err := s.allowAuthorize(c.Def.ID, u.Sub); err != nil {
		return nil, err
	}
	st, err := s.newState(ctx, c, u, in, req.ReturnURL, req.Delegations, hint, false)
	if err != nil {
		return nil, err
	}
	return &AuthorizeResponse{AuthorizeURL: st.AuthorizeURL, ExpiresAt: st.ExpiresAt}, nil
}

func (s *Service) integrationFor(c *auth.Caller, id string, owner Owner) (*config.Integration, error) {
	if id == "" {
		return nil, Invalid("integration is required")
	}
	if !c.Def.HasIntegration(id) {
		return nil, Err("caller_not_allowed")
	}
	in, _ := s.cfg.Integration(id)
	t := owner.Type
	if t == "" {
		t = "user"
	}
	if t == "tenant" {
		return nil, Invalid("tenant-owned connections are not supported before Phase 4")
	}
	if t != "user" || !in.AllowsOwnerType(t) {
		return nil, Invalid("owner.type not allowed for this integration")
	}
	return in, nil
}

// returnURLAllowed is an exact match against the caller's list (R9).
func (s *Service) returnURLAllowed(c *auth.Caller, u string) bool {
	return u != "" && slices.Contains(c.Def.ReturnURLs, u)
}

// checkDelegations applies section 6.3: each target is in may_delegate_to;
// each integration is the target's and on the same client.
func (s *Service) checkDelegations(c *auth.Caller, oauthClient string, dels []store.DelegationRequest) error {
	for _, d := range dels {
		if !c.Def.MayDelegate(d.Caller) {
			return Err("delegation_not_allowed")
		}
		target, ok := s.cfg.Caller(d.Caller)
		if !ok || len(d.Integrations) == 0 {
			return Err("delegation_not_allowed")
		}
		for _, iid := range d.Integrations {
			ti, ok := s.cfg.Integration(iid)
			if !ok || !target.HasIntegration(iid) || ti.OAuthClient != oauthClient {
				return Err("delegation_not_allowed")
			}
		}
	}
	return nil
}

func (s *Service) newState(ctx context.Context, c *auth.Caller, u *auth.User, in *config.Integration, returnURL string,
	dels []store.DelegationRequest, loginHint string, reusable bool) (*store.State, error) {
	state := randomToken(32)
	verifier := randomToken(32)
	sum := sha256.Sum256([]byte(verifier))
	st := &store.State{
		ID:             hashHex(state),
		Caller:         c.Def.ID,
		InitiatingUser: u.Sub,
		OwnerType:      "user",
		OwnerID:        u.Sub,
		Integration:    in.ID,
		OAuthClient:    in.OAuthClient,
		Delegations:    dels,
		PKCEVerifier:   verifier,
		ReturnURL:      returnURL,
		Reusable:       reusable,
		ExpiresAt:      time.Now().Add(StateTTL).UTC().Truncate(time.Second),
	}
	a, err := s.adapter(in.OAuthClient)
	if err != nil {
		return nil, err
	}
	st.AuthorizeURL = a.AuthorizeURL(provider.AuthorizeParams{
		State:         state,
		CodeChallenge: base64.RawURLEncoding.EncodeToString(sum[:]),
		Scopes:        in.Scopes,
		LoginHint:     loginHint,
	})
	if err := s.st.Repo().CreateState(ctx, st); err != nil {
		return nil, err
	}
	return st, nil
}

// --- GET /oauth/callback ----------------------------------------------------

// CallbackError is shown as a page: there is no return URL to send the
// browser to.
type CallbackError struct{ Message string }

func (e *CallbackError) Error() string { return e.Message }

// Callback checks the state, keeps the provider code encrypted and returns
// the return URL with a completion code (section 6.4). It never creates a
// connection (R1).
func (s *Service) Callback(ctx context.Context, q url.Values) (string, error) {
	state := q.Get("state")
	if state == "" {
		return "", &CallbackError{"The consent link is incomplete."}
	}
	repo := s.st.Repo()
	st, err := repo.StateForCallback(ctx, hashHex(state))
	if errors.Is(err, store.ErrNotFound) {
		return "", &CallbackError{"This consent is unknown or has already been used."}
	}
	if err != nil {
		return "", err
	}
	if st.Phase != store.PhasePending {
		return "", &CallbackError{"This consent has already been used."}
	}
	outcome := func(code string) (string, error) {
		if err := repo.MarkStateUsed(ctx, st.ID); err != nil {
			return "", err
		}
		return st.ReturnURL + "?" + url.Values{"status": {"error"}, "code": {code}}.Encode(), nil
	}
	if time.Now().After(st.ExpiresAt) {
		return outcome("state_expired")
	}
	code := q.Get("code")
	if q.Get("error") != "" || code == "" {
		return outcome("consent_denied")
	}

	completion := "cmp_" + randomToken(32)
	ref := crypto.RowRef{ID: st.ID, OwnerType: st.OwnerType, OwnerID: st.OwnerID, OAuthClient: st.OAuthClient}
	dk, wrapped, ver, err := s.keys.NewDataKey(ref)
	if err != nil {
		return "", err
	}
	enc, err := dk.Encrypt(ref, crypto.FieldProviderCode, []byte(code))
	dk.Wipe()
	if err != nil {
		return "", err
	}
	err = repo.AwaitCompletion(ctx, st.ID, hashHex(completion), enc, wrapped, ver, time.Now().Add(CompletionTTL))
	if errors.Is(err, store.ErrNotFound) {
		return "", &CallbackError{"This consent has already been used or has expired."}
	}
	if err != nil {
		return "", err
	}
	return st.ReturnURL + "?" + url.Values{"completion": {completion}}.Encode(), nil
}

// --- POST /connections/complete ---------------------------------------------

// Complete creates or updates the connection, with the JWT of the user who
// started the consent (section 6.4a, R1).
func (s *Service) Complete(ctx context.Context, c *auth.Caller, u *auth.User, completion string) (*ConnectionView, error) {
	if u == nil {
		return nil, Err("invalid_user_token")
	}
	repo := s.st.Repo()
	st, err := repo.StateByCompletion(ctx, hashHex(completion))
	if errors.Is(err, store.ErrNotFound) {
		return nil, Err("invalid_completion")
	}
	if err != nil {
		return nil, err
	}
	// 1. Issued to this caller, not expired, not used.
	if st.Caller != c.Def.ID {
		return nil, Err("invalid_completion")
	}
	if st.Phase == store.PhaseUsed {
		// Idempotent repeat by the same user (section 6.1).
		if st.ConnectionID != nil && st.InitiatingUser == u.Sub {
			conn, err := repo.Connection(ctx, *st.ConnectionID)
			if err == nil {
				if _, err := s.adapter(conn.OAuthClient); err != nil {
					return nil, err // its client left the configuration meanwhile (R37)
				}
				return s.view(ctx, c, conn)
			}
		}
		return nil, Err("invalid_completion")
	}
	if st.Phase != store.PhaseAwaitingCompletion || time.Now().After(st.ExpiresAt) {
		return nil, Err("invalid_completion")
	}
	// 2. The signed-in user is the one who started the flow. Otherwise the
	// provider code is discarded without being exchanged.
	if st.InitiatingUser != u.Sub {
		if _, err := repo.ClaimCompletion(ctx, st.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, Action: "connection.complete",
			Outcome: "denied", Reason: "owner_mismatch"})
		return nil, Err("owner_mismatch")
	}
	// The client of the consent may have left the configuration meanwhile.
	// The state is left as it is: it expires.
	adapter, err := s.adapter(st.OAuthClient)
	if err != nil {
		s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, Action: "connection.complete",
			Outcome: "failed", Reason: store.ReasonClientNotConfigured})
		return nil, err
	}
	claimed, err := repo.ClaimCompletion(ctx, st.ID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, Err("invalid_completion") // claimed concurrently
	}
	if err != nil {
		return nil, err
	}
	code, err := s.decryptCode(claimed)
	if err != nil {
		return nil, err
	}

	// 3. Code exchange with the PKCE verifier, outside any transaction.
	toks, err := adapter.ExchangeCode(ctx, code, claimed.PKCEVerifier)
	if err != nil {
		s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, Action: "connection.complete",
			Outcome: "failed", Reason: errCode(err)})
		if pe, ok := provider.AsError(err); ok && pe.Kind == provider.KindReauth {
			return nil, Err("invalid_completion") // code expired or already used (V9)
		}
		return nil, providerErr(err)
	}

	// 4. For an existing connection, the external account must be the same.
	existing, err := repo.ConnectionByOwner(ctx, claimed.OwnerType, claimed.OwnerID, claimed.OAuthClient)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if existing != nil {
		if existing.ExternalSub != toks.Account.Sub {
			s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, ConnectionID: existing.ID,
				Action: "connection.complete", Outcome: "denied", Reason: "external_account_mismatch"})
			return nil, Err("external_account_mismatch")
		}
		if existing.Status == "suspended" {
			return nil, s.statusErr(existing)
		}
	}

	conn := &store.Connection{
		ID: "conn_" + rand.Text(), OwnerType: claimed.OwnerType, OwnerID: claimed.OwnerID,
		OAuthClient: claimed.OAuthClient, ExternalSub: toks.Account.Sub, ExternalEmail: toks.Account.Email,
		GrantedScopes: toks.Scopes, Status: "active",
	}
	if existing != nil {
		conn.ID = existing.ID
		conn.CreatedAt = existing.CreatedAt
	}
	ref := rowRef(conn)
	dk, wrapped, ver, err := s.keys.NewDataKey(ref)
	if err != nil {
		return nil, err
	}
	defer dk.Wipe()
	conn.DataKey, conn.KeyVersion = wrapped, ver
	if conn.RefreshToken, err = dk.Encrypt(ref, crypto.FieldRefreshToken, []byte(toks.RefreshToken.Reveal())); err != nil {
		return nil, err
	}
	if conn.AccessToken, err = dk.Encrypt(ref, crypto.FieldAccessToken, []byte(toks.AccessToken.Reveal())); err != nil {
		return nil, err
	}
	exp := toks.ExpiresAt.UTC()
	conn.AccessExpiresAt = &exp

	err = s.st.InTx(ctx, func(tx store.Repo) error {
		var event string
		if existing == nil {
			if err := tx.InsertConnection(ctx, conn); err != nil {
				return err
			}
			event = "connection.created"
		} else {
			// The previous refresh token is discarded, never revoked (R7).
			if err := tx.ReplaceConsent(ctx, conn); err != nil {
				return err
			}
			switch {
			case existing.Status == "needs_reauth":
				event = "connection.restored"
			case !sameSet(existing.GrantedScopes, conn.GrantedScopes):
				event = "connection.scopes_changed"
			}
		}
		for _, d := range claimed.Delegations {
			if err := tx.PutDelegation(ctx, conn.ID, d.Caller, d.Integrations, u.Sub); err != nil {
				return err
			}
		}
		if err := tx.SetStateConnection(ctx, claimed.ID, conn.ID); err != nil {
			return err
		}
		if event != "" {
			if err := tx.InsertEvent(ctx, event, conn.ID, conn.OAuthClient, s.eventPayload(event, conn, "")); err != nil {
				return err
			}
		}
		return tx.InsertAudit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, ConnectionID: conn.ID,
			Action: "connection.complete", Scopes: conn.GrantedScopes, Outcome: "success"})
	})
	if err != nil {
		return nil, err
	}
	saved, err := repo.Connection(ctx, conn.ID)
	if err != nil {
		return nil, err
	}
	return s.view(ctx, c, saved)
}

func (s *Service) decryptCode(st *store.State) (string, error) {
	if st.CodeKeyVersion == nil {
		return "", Err("invalid_completion")
	}
	ref := crypto.RowRef{ID: st.ID, OwnerType: st.OwnerType, OwnerID: st.OwnerID, OAuthClient: st.OAuthClient}
	dk, err := s.keys.UnwrapDataKey(ref, *st.CodeKeyVersion, st.CodeDataKey)
	if err != nil {
		return "", err
	}
	defer dk.Wipe()
	pt, err := dk.Decrypt(ref, crypto.FieldProviderCode, st.ProviderCode)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// --- POST /tokens -----------------------------------------------------------

// TokenRequest is the body of POST /tokens.
type TokenRequest struct {
	Integration   string `json:"integration"`
	Owner         Owner  `json:"owner"`
	ReturnURL     string `json:"return_url"`
	MinTTLSeconds int    `json:"min_ttl_seconds"`
}

// TokenResponse is its answer. It carries the only token value that ever
// leaves Arcanum.
type TokenResponse struct {
	AccessToken     string          `json:"access_token"`
	TokenType       string          `json:"token_type"`
	ExpiresAt       time.Time       `json:"expires_at"`
	Scopes          []string        `json:"scopes"`
	ConnectionID    string          `json:"connection_id"`
	ExternalAccount ExternalAccount `json:"external_account"`
}

// ExternalAccount is the provider account of a connection.
type ExternalAccount struct {
	Sub   string `json:"sub"`
	Email string `json:"email"`
}

// Token returns a provider access token, refreshing it when needed (section 6.5).
func (s *Service) Token(ctx context.Context, c *auth.Caller, u *auth.User, req TokenRequest) (*TokenResponse, error) {
	if err := s.allowTokens(c.Def.ID); err != nil {
		return nil, err
	}
	// Section 4.8: an operator paused release. Nothing else is decided or read.
	if p, err := s.paused(ctx, c.Def.ID); err != nil {
		return nil, err
	} else if p != nil {
		uid := ""
		if u != nil {
			uid = u.Sub
		}
		s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: uid, Action: "token.release", Outcome: "denied", Reason: "release_paused"})
		return nil, Err("release_paused")
	}
	in, err := s.integrationFor(c, req.Integration, req.Owner)
	if err != nil {
		return nil, err
	}
	ownerID := req.Owner.ID
	if u != nil {
		if ownerID != "" && ownerID != u.Sub {
			s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, Action: "token.release",
				Outcome: "denied", Reason: "owner_mismatch"})
			return nil, Err("owner_mismatch")
		}
		ownerID = u.Sub
	} else if ownerID == "" {
		return nil, Invalid("owner.id is required without a user token")
	}
	minTTL := DefaultMinTTL
	if req.MinTTLSeconds != 0 {
		m := time.Duration(req.MinTTLSeconds) * time.Second
		if m < 0 || m > MaxMinTTL {
			return nil, Invalid(fmt.Sprintf("min_ttl_seconds must be at most %d", int(MaxMinTTL.Seconds())))
		}
		minTTL = max(minTTL, m)
	}
	if req.ReturnURL != "" && !s.returnURLAllowed(c, req.ReturnURL) {
		return nil, Err("return_url_not_allowed")
	}
	userID := ""
	if u != nil {
		userID = u.Sub
	}
	deny := func(e *Error, connID string) error {
		s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: userID, ConnectionID: connID,
			Action: "token.release", Scopes: in.Scopes, Outcome: "denied", Reason: e.Code})
		return s.withConsentURL(ctx, c, u, in, req.ReturnURL, e)
	}

	repo := s.st.Repo()
	conn, err := repo.ConnectionByOwner(ctx, "user", ownerID, in.OAuthClient)
	if errors.Is(err, store.ErrNotFound) {
		if u == nil {
			return nil, deny(Err("delegation_required"), "")
		}
		return nil, deny(Err("connection_required").With("integration", in.ID), "")
	}
	if err != nil {
		return nil, err
	}
	if u == nil {
		ok, err := s.delegated(ctx, conn.ID, c.Def.ID, in.ID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, deny(Err("delegation_required"), conn.ID)
		}
	}
	if e := s.statusErr(conn); e != nil {
		return nil, deny(e.With("integration", in.ID), conn.ID)
	}
	if !covers(conn.GrantedScopes, in.Scopes) {
		return nil, deny(Err("insufficient_scope").With("integration", in.ID), conn.ID)
	}

	tok, err := s.accessToken(ctx, conn, minTTL)
	if err != nil {
		var e *Error
		if errors.As(err, &e) {
			return nil, deny(e.With("integration", in.ID), conn.ID)
		}
		return nil, err
	}
	s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: userID, ConnectionID: conn.ID,
		Action: "token.release", Scopes: in.Scopes, Outcome: "success"})
	return &TokenResponse{
		AccessToken:     tok.at.Reveal(),
		TokenType:       "Bearer",
		ExpiresAt:       tok.exp,
		Scopes:          tok.scopes,
		ConnectionID:    conn.ID,
		ExternalAccount: ExternalAccount{Sub: conn.ExternalSub, Email: conn.ExternalEmail},
	}, nil
}

// withConsentURL adds authorize_url to connection_required, reauth_required
// and insufficient_scope when a user and a return URL are present, reusing a
// pending state (R12).
func (s *Service) withConsentURL(ctx context.Context, c *auth.Caller, u *auth.User, in *config.Integration, returnURL string, e *Error) error {
	if u == nil || returnURL == "" {
		return e
	}
	switch e.Code {
	case "connection_required", "reauth_required", "insufficient_scope":
	default:
		return e
	}
	repo := s.st.Repo()
	st, err := repo.FindReusableState(ctx, c.Def.ID, u.Sub, in.ID, returnURL, ReuseMinLeft)
	if errors.Is(err, store.ErrNotFound) {
		n, err := repo.CountPendingStates(ctx, c.Def.ID, u.Sub)
		if err != nil || n >= MaxPendingStates {
			return e // the error stays usable without a URL
		}
		hint := u.Email
		if conn, err := repo.ConnectionByOwner(ctx, "user", u.Sub, in.OAuthClient); err == nil {
			hint = conn.ExternalEmail
		}
		if st, err = s.newState(ctx, c, u, in, returnURL, nil, hint, true); err != nil {
			s.log.Error("create state", "err", err)
			return e
		}
	} else if err != nil {
		s.log.Error("find state", "err", err)
		return e
	}
	return e.With("authorize_url", st.AuthorizeURL)
}

func (s *Service) delegated(ctx context.Context, connID, caller, integration string) (bool, error) {
	dels, err := s.st.Repo().Delegations(ctx, connID)
	if err != nil {
		return false, err
	}
	for _, d := range dels {
		if d.Caller == caller && slices.Contains(d.Integrations, integration) {
			return true, nil
		}
	}
	return false, nil
}

type issued struct {
	at     secret.AccessToken
	exp    time.Time
	scopes []string
}

// accessToken implements section 5.4: cached token without lock; otherwise
// one refresh per connection per process (single-flight) under a database
// lease, with no transaction open during the provider call (R5).
func (s *Service) accessToken(ctx context.Context, conn *store.Connection, minTTL time.Duration) (*issued, error) {
	if tok, err := s.cached(conn, minTTL); err != nil || tok != nil {
		return tok, err
	}
	ch := s.sf.DoChan(conn.ID, func() (v any, err error) {
		defer s.recoverRefresh(conn.ID, &err)
		// One token of the connection's bucket per shared refresh, not per waiter.
		if ok, wait := s.lim.refresh.Allow(conn.ID); !ok {
			return wait, errRefreshLimited
		}
		// The shared refresh must not stop when the first waiter goes away.
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), refreshWorkTimeout)
		defer cancel()
		return s.refresh(wctx, conn.ID, minTTL)
	})
	select {
	case r := <-ch:
		if errors.Is(r.Err, errRefreshLimited) {
			// Above the limit the cached token is returned, if it still has life
			// (OP4); otherwise the caller waits for the bucket.
			if tok, err := s.cached(conn, time.Minute); err != nil || tok != nil {
				return tok, err
			}
			wait, _ := r.Val.(time.Duration)
			return nil, s.limited("refresh", "", wait)
		}
		if r.Err != nil {
			// The result is shared by every waiter; each caller adds its own fields.
			var e *Error
			if errors.As(r.Err, &e) {
				return nil, e.clone()
			}
			return nil, r.Err
		}
		return r.Val.(*issued), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// cached returns the stored access token if it has at least minTTL left.
func (s *Service) cached(conn *store.Connection, minTTL time.Duration) (*issued, error) {
	if conn.AccessToken == nil || conn.AccessExpiresAt == nil || conn.AccessExpiresAt.Before(time.Now().Add(minTTL)) {
		return nil, nil
	}
	ref := rowRef(conn)
	dk, err := s.keys.UnwrapDataKey(ref, conn.KeyVersion, conn.DataKey)
	if err != nil {
		return nil, fmt.Errorf("connection %s: %w", conn.ID, err)
	}
	defer dk.Wipe()
	pt, err := dk.Decrypt(ref, crypto.FieldAccessToken, conn.AccessToken)
	if err != nil {
		return nil, fmt.Errorf("connection %s: %w", conn.ID, err)
	}
	return &issued{at: secret.NewAccessToken(string(pt)), exp: conn.AccessExpiresAt.UTC(), scopes: conn.GrantedScopes}, nil
}

func (s *Service) refresh(ctx context.Context, id string, minTTL time.Duration) (*issued, error) {
	repo := s.st.Repo()
	leaseID := randomToken(16)
	var conn *store.Connection
	for {
		var err error
		conn, err = repo.TakeLease(ctx, id, leaseID, LeaseDuration)
		if err == nil {
			break
		}
		if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		// Another process holds the lease, or the state changed: re-read
		// every 200 ms for at most the lease duration (section 5.4, step 3).
		tok, retry, err := s.waitForLease(ctx, id, minTTL)
		if err != nil || tok != nil {
			return tok, err
		}
		if !retry {
			return nil, Err("provider_unavailable")
		}
	}

	adapter, err := s.adapter(conn.OAuthClient)
	if err != nil {
		return nil, s.clientNotConfigured(ctx, conn, leaseID)
	}

	ref := rowRef(conn)
	dk, err := s.keys.UnwrapDataKey(ref, conn.KeyVersion, conn.DataKey)
	if err != nil {
		_ = repo.ReleaseLease(ctx, id, leaseID, "decrypt_failed")
		return nil, fmt.Errorf("connection %s: %w", id, err)
	}
	defer dk.Wipe()
	rtRaw, err := dk.Decrypt(ref, crypto.FieldRefreshToken, conn.RefreshToken)
	if err != nil {
		_ = repo.ReleaseLease(ctx, id, leaseID, "decrypt_failed")
		return nil, fmt.Errorf("connection %s: %w", id, err)
	}
	rt := secret.NewRefreshToken(string(rtRaw))
	clear(rtRaw)

	// Provider call outside any transaction (section 5.4, step 4).
	toks, err := adapter.Refresh(ctx, rt)
	if err != nil {
		if pe, ok := provider.AsError(err); ok {
			s.metrics.Inc("arcanum_provider_refresh_total", "outcome", map[provider.Kind]string{
				provider.KindReauth: "reauth", provider.KindClient: "client_error", provider.KindUnavailable: "unavailable"}[pe.Kind],
				"code", codeLabel(pe.Code))
		}
		return nil, s.refreshFailed(ctx, conn, leaseID, err)
	}
	s.metrics.Inc("arcanum_provider_refresh_total", "outcome", "success", "code", "")

	res := store.RefreshResult{AccessExpiresAt: toks.ExpiresAt.UTC()}
	if len(toks.Scopes) > 0 {
		res.GrantedScopes = toks.Scopes
	}
	enc := dk
	if !toks.RefreshToken.IsZero() {
		// A new refresh token gets a new data key (section 4.7).
		ndk, wrapped, ver, err := s.keys.NewDataKey(ref)
		if err != nil {
			return nil, err
		}
		defer ndk.Wipe()
		if res.RefreshToken, err = ndk.Encrypt(ref, crypto.FieldRefreshToken, []byte(toks.RefreshToken.Reveal())); err != nil {
			return nil, err
		}
		res.DataKey, res.KeyVersion, enc = wrapped, ver, ndk
	}
	if res.AccessToken, err = enc.Encrypt(ref, crypto.FieldAccessToken, []byte(toks.AccessToken.Reveal())); err != nil {
		return nil, err
	}
	written, err := repo.StoreRefresh(ctx, id, leaseID, res)
	if err != nil {
		return nil, err
	}
	if !written {
		// The lease expired and another request took it: the token is
		// still valid, but this request does not overwrite the row.
		s.log.Warn("refresh lease lost before write", "connection", id)
	}
	scopes := conn.GrantedScopes
	if res.GrantedScopes != nil {
		scopes = res.GrantedScopes
	}
	return &issued{at: toks.AccessToken, exp: res.AccessExpiresAt, scopes: scopes}, nil
}

// waitForLease polls the row while another request refreshes. It returns a
// token when one appears, retry=true when the lease expired without one.
func (s *Service) waitForLease(ctx context.Context, id string, minTTL time.Duration) (*issued, bool, error) {
	deadline := time.Now().Add(LeaseDuration)
	for time.Now().Before(deadline) {
		select {
		case <-time.After(s.LeasePoll):
		case <-ctx.Done():
			return nil, false, ctx.Err()
		}
		c, err := s.st.Repo().Connection(ctx, id)
		if err != nil {
			return nil, false, err
		}
		if e := s.statusErr(c); e != nil {
			return nil, false, e
		}
		if tok, err := s.cached(c, minTTL); err != nil || tok != nil {
			return tok, false, err
		}
		if c.LeaseUntil == nil || c.LeaseUntil.Before(time.Now()) {
			return nil, true, nil
		}
	}
	return nil, true, nil
}

// clientNotConfigured handles a refresh of a connection whose OAuth client
// is not in the configuration: no provider call is possible. The connection
// is suspended under the lease, so the keep-alive skips it and the next
// request answers at once; the event and the audit row say why. Only an
// operator can resolve it: put the client id back, or revoke the connection.
func (s *Service) clientNotConfigured(ctx context.Context, conn *store.Connection, leaseID string) error {
	const reason = store.ReasonClientNotConfigured
	s.log.Error("connection on an OAuth client that is not configured: suspended",
		"connection", conn.ID, "oauth_client", conn.OAuthClient)
	err := s.st.InTx(ctx, func(tx store.Repo) error {
		c, err := tx.SuspendLeased(ctx, conn.ID, leaseID, reason)
		if err != nil || c == nil {
			return err
		}
		if err := tx.InsertEvent(ctx, "connection.suspended", c.ID, c.OAuthClient,
			s.eventPayload("connection.suspended", c, reason)); err != nil {
			return err
		}
		return tx.InsertAudit(ctx, store.Audit{Caller: configActor, UserID: c.OwnerID, ConnectionID: c.ID,
			Action: "connection.suspend", Outcome: "success", Reason: reason})
	})
	if err != nil {
		// Do not keep the lease of a row nobody can refresh.
		_ = s.st.Repo().ReleaseLease(ctx, conn.ID, leaseID, reason)
		return err
	}
	return Err(reason)
}

// recoverRefresh turns a panic of a refresh into an error. It runs inside
// the single-flight function: a panic there is raised again in a new
// goroutine when other callers wait on the same key, where nothing can
// recover it and the process stops. It is a last defence: the lease of the
// refresh stays until it expires.
func (s *Service) recoverRefresh(connID string, err *error) {
	if r := recover(); r != nil {
		s.log.Error("refresh panicked", "connection", connID, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		*err = fmt.Errorf("refresh of connection %s panicked: %v", connID, r)
	}
}

// refreshFailed applies the mapping table of section 6.7.
func (s *Service) refreshFailed(ctx context.Context, conn *store.Connection, leaseID string, err error) error {
	repo := s.st.Repo()
	pe, ok := provider.AsError(err)
	if !ok {
		_ = repo.ReleaseLease(ctx, conn.ID, leaseID, "")
		return Err("provider_unavailable")
	}
	switch pe.Kind {
	case provider.KindReauth:
		// needs_reauth at the first rejection (R11).
		txErr := s.st.InTx(ctx, func(tx store.Repo) error {
			changed, err := tx.MarkNeedsReauth(ctx, conn.ID, leaseID, pe.Reason)
			if err != nil || !changed {
				return err
			}
			c := *conn
			c.Status = "needs_reauth"
			return tx.InsertEvent(ctx, "connection.needs_reauth", conn.ID, conn.OAuthClient,
				s.eventPayload("connection.needs_reauth", &c, pe.Reason))
		})
		if txErr != nil {
			return txErr
		}
		return Err("reauth_required")
	case provider.KindClient:
		_ = repo.ReleaseLease(ctx, conn.ID, leaseID, pe.Code)
		s.log.Error("provider rejected the client", "oauth_client", conn.OAuthClient, "code", pe.Code)
		return Err("provider_error")
	default:
		_ = repo.ReleaseLease(ctx, conn.ID, leaseID, "")
		return Err("provider_unavailable")
	}
}

// --- GET /connections/{id} --------------------------------------------------

// ConnectionView is a connection as callers see it (section 6.6), without tokens.
type ConnectionView struct {
	ID              string              `json:"id"`
	Owner           Owner               `json:"owner"`
	OAuthClient     string              `json:"oauth_client"`
	Provider        string              `json:"provider"`
	Status          string              `json:"status"`
	GrantedScopes   []string            `json:"granted_scopes"`
	ExternalAccount ExternalAccount     `json:"external_account"`
	Integrations    []IntegrationStatus `json:"integrations"`
	Delegations     []DelegationView    `json:"delegations"`
	CreatedAt       time.Time           `json:"created_at"`
	LastRefreshAt   *time.Time          `json:"last_refresh_at"`
	LastError       *string             `json:"last_error"`
}

// IntegrationStatus says whether the granted scopes cover an integration.
type IntegrationStatus struct {
	ID        string `json:"id"`
	Satisfied bool   `json:"satisfied"`
}

// DelegationView is a delegation in a connection view.
type DelegationView struct {
	Caller       string   `json:"caller"`
	Integrations []string `json:"integrations"`
}

// Connection returns a connection visible to the caller (R8). Anything else
// is connection_not_found.
func (s *Service) Connection(ctx context.Context, c *auth.Caller, id string) (*ConnectionView, error) {
	conn, err := s.st.Repo().Connection(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, Err("connection_not_found")
	}
	if err != nil {
		return nil, err
	}
	if !slices.Contains(s.cfg.OAuthClientsOf(c.Def), conn.OAuthClient) {
		return nil, Err("connection_not_found")
	}
	return s.view(ctx, c, conn)
}

func (s *Service) view(ctx context.Context, c *auth.Caller, conn *store.Connection) (*ConnectionView, error) {
	dels, err := s.st.Repo().Delegations(ctx, conn.ID)
	if err != nil {
		return nil, err
	}
	return s.viewWith(c, conn, dels), nil
}

func (s *Service) viewWith(c *auth.Caller, conn *store.Connection, dels []store.Delegation) *ConnectionView {
	provider := "" // a client that is not configured has none (R37)
	if oc, ok := s.cfg.OAuthClient(conn.OAuthClient); ok {
		provider = oc.Provider
	}
	v := &ConnectionView{
		ID: conn.ID, Owner: Owner{Type: conn.OwnerType, ID: conn.OwnerID}, OAuthClient: conn.OAuthClient,
		Provider: provider, Status: conn.Status, GrantedScopes: conn.GrantedScopes,
		ExternalAccount: ExternalAccount{Sub: conn.ExternalSub, Email: conn.ExternalEmail},
		Integrations:    []IntegrationStatus{}, Delegations: []DelegationView{},
		CreatedAt: conn.CreatedAt.UTC(), LastRefreshAt: conn.LastRefreshAt, LastError: conn.LastError,
	}
	for _, iid := range c.Def.Integrations {
		if in, ok := s.cfg.Integration(iid); ok && in.OAuthClient == conn.OAuthClient {
			v.Integrations = append(v.Integrations, IntegrationStatus{ID: iid, Satisfied: covers(conn.GrantedScopes, in.Scopes)})
		}
	}
	for _, d := range dels {
		v.Delegations = append(v.Delegations, DelegationView{Caller: d.Caller, Integrations: d.Integrations})
	}
	return v
}

// --- helpers ----------------------------------------------------------------

// eventPayload is the event document of section 6.8, without its id.
func (s *Service) eventPayload(typ string, conn *store.Connection, reason string) map[string]any {
	var integrations []string
	for _, in := range s.cfg.IntegrationsOnClient(conn.OAuthClient) {
		if covers(conn.GrantedScopes, in.Scopes) {
			integrations = append(integrations, in.ID)
		}
	}
	p := map[string]any{
		"type":        typ,
		"occurred_at": time.Now().UTC(),
		"connection": map[string]any{
			"id":           conn.ID,
			"owner":        Owner{Type: conn.OwnerType, ID: conn.OwnerID},
			"oauth_client": conn.OAuthClient,
			"status":       conn.Status,
			"integrations": integrations,
		},
	}
	if reason != "" {
		p["reason"] = reason
	}
	return p
}

func (s *Service) audit(ctx context.Context, a store.Audit) {
	if a.Action == "token.release" {
		out := a.Outcome
		if out != "success" {
			out = a.Reason
		}
		s.metrics.Inc("arcanum_token_releases_total", "caller", a.Caller, "outcome", out)
	}
	if err := s.st.Repo().InsertAudit(ctx, a); err != nil {
		s.log.Error("audit write failed", "action", a.Action, "err", err)
	}
}

// statusErr is the refusal a connection's state implies. A suspended
// connection whose OAuth client is not configured answers that, not
// owner_suspended: the owner was not disabled, and only an operator can help.
func (s *Service) statusErr(c *store.Connection) *Error {
	switch c.Status {
	case "suspended":
		if _, err := s.adapter(c.OAuthClient); err != nil {
			return Err(store.ReasonClientNotConfigured)
		}
		return Err("owner_suspended")
	case "needs_reauth":
		return Err("reauth_required")
	}
	return nil
}

func providerErr(err error) *Error {
	if pe, ok := provider.AsError(err); ok && pe.Kind == provider.KindClient {
		return Err("provider_error")
	}
	return Err("provider_unavailable")
}

func errCode(err error) string {
	if pe, ok := provider.AsError(err); ok {
		return pe.Code
	}
	return "error"
}

func rowRef(c *store.Connection) crypto.RowRef {
	return crypto.RowRef{ID: c.ID, OwnerType: c.OwnerType, OwnerID: c.OwnerID, OAuthClient: c.OAuthClient}
}

func covers(granted, required []string) bool {
	for _, r := range required {
		if !slices.Contains(granted, r) {
			return false
		}
	}
	return true
}

func sameSet(a, b []string) bool {
	return covers(a, b) && covers(b, a)
}

func randomToken(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hashHex(v string) string {
	s := sha256.Sum256([]byte(v))
	return hex.EncodeToString(s[:])
}
