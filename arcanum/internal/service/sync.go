package service

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"runtime/debug"
	"slices"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/crypto"
	"github.com/stefanofoti/arcanum/arcanum/internal/keycloak"
	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// Actor recorded in the audit log for changes made by the user-state sync.
const syncActor = "arcanum:keycloak-sync"

// fullCheckRate is the request rate of the hourly check (section 4.3a).
const fullCheckRate = 10 // per second

// SetKeycloak sets the admin-API client of the instance's realm.
func (s *Service) SetKeycloak(c *keycloak.Client) { s.kc = c }

// Run runs the background work until ctx ends: the user-state checks of
// section 4.3a, and the hourly retention purge. The first
// round runs at once, so a restart applies every change made meanwhile.
func (s *Service) Run(ctx context.Context) {
	tick := time.NewTicker(s.cfg.KeycloakSync.DisabledInterval)
	defer tick.Stop()
	s.WarnUnknownClients(ctx)
	var lastPurge time.Time
	step := func(what string, f func() error) {
		// A panic in one step is logged and the loop goes on: the
		// background work must not stop the instance.
		defer func() {
			if r := recover(); r != nil {
				s.log.Error(what+" panicked", "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			}
		}()
		if err := f(); err != nil && ctx.Err() == nil {
			s.log.Error(what+" failed", "err", err)
		}
	}
	for {
		step("keycloak sync", func() error { return s.Sync(ctx, false) })
		step("keep-alive", func() error { return s.KeepAliveRound(ctx) })
		step("master-key re-wrap", func() error { return s.RewrapKeys(ctx) })
		if time.Since(lastPurge) >= time.Hour {
			step("retention purge", func() error {
				err := s.st.PurgeExpired(ctx, EventRetention, time.Duration(s.cfg.AuditRetentionDays)*24*time.Hour)
				if err == nil {
					lastPurge = time.Now()
				}
				return err
			})
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// WarnUnknownClients logs one warning per OAuth client id that connections
// use and the configuration does not define, with the number of those
// connections. They cannot be refreshed or revoked at the provider; the
// gauge arcanum_connections_unknown_client says the same to monitoring.
func (s *Service) WarnUnknownClients(ctx context.Context) {
	unknown, err := s.unknownClients(ctx)
	if err != nil {
		s.log.Error("count connections per OAuth client", "err", err)
		return
	}
	for _, id := range slices.Sorted(maps.Keys(unknown)) {
		s.log.Warn("connections use an OAuth client that is not configured: they are suspended at their next refresh; "+
			"put the client id back in oauth_clients or revoke them", "oauth_client", id, "connections", unknown[id])
	}
}

// unknownClients counts the connections per OAuth client id without an adapter.
func (s *Service) unknownClients(ctx context.Context) (map[string]int, error) {
	per, err := s.st.Repo().ConnectionsPerClient(ctx)
	if err != nil {
		return nil, err
	}
	for id := range per {
		if _, err := s.adapter(id); err == nil {
			delete(per, id)
		}
	}
	return per, nil
}

// Sync runs the disabled-users check, and the per-owner check when it is due
// or forced. It is what `arcanum admin sync run` will call (WP 2.10b).
func (s *Service) Sync(ctx context.Context, forceFull bool) error {
	if err := s.syncDisabled(ctx); err != nil {
		return fmt.Errorf("disabled-users check: %w", err)
	}
	_, lastFull, err := s.st.Repo().SyncTimes(ctx)
	if err != nil {
		return err
	}
	if forceFull || time.Since(lastFull) >= s.cfg.KeycloakSync.FullInterval {
		if err := s.syncFull(ctx); err != nil {
			return fmt.Errorf("per-owner check: %w", err)
		}
	}
	return nil
}

// syncDisabled is the one-minute check: suspend owners listed as disabled;
// for suspended owners no longer listed, read the user and restore or revoke.
func (s *Service) syncDisabled(ctx context.Context) error {
	kc := s.kc
	if kc == nil {
		return errors.New("no Keycloak client")
	}
	disabled, err := kc.DisabledUsers(ctx)
	if err != nil {
		return err
	}
	repo := s.st.Repo()
	toSuspend, err := repo.OwnersAmong(ctx, disabled)
	if err != nil {
		return err
	}
	for _, owner := range toSuspend {
		if err := s.suspendOwner(ctx, owner); err != nil {
			return err
		}
	}
	isDisabled := map[string]bool{}
	for _, id := range disabled {
		isDisabled[id] = true
	}
	suspended, err := repo.SuspendedOwners(ctx)
	if err != nil {
		return err
	}
	maxAge := time.Duration(s.cfg.SuspensionMaxDays) * 24 * time.Hour
	for _, o := range suspended {
		if isDisabled[o.OwnerID] {
			if time.Since(o.Since) > maxAge {
				if err := s.revokeOwner(ctx, o.OwnerID, "suspension_expired"); err != nil {
					return err
				}
			}
			continue
		}
		if err := s.checkOwner(ctx, kc, o.OwnerID); err != nil {
			return err
		}
	}
	return repo.MarkSync(ctx, false)
}

// syncFull is the hourly check: read every owner, at most 10 per second.
func (s *Service) syncFull(ctx context.Context) error {
	kc := s.kc
	owners, err := s.st.Repo().AllOwners(ctx)
	if err != nil {
		return err
	}
	tick := time.NewTicker(time.Second / fullCheckRate)
	defer tick.Stop()
	for _, owner := range owners {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
		if err := s.checkOwner(ctx, kc, owner); err != nil {
			return err
		}
	}
	return s.st.Repo().MarkSync(ctx, true)
}

// checkOwner aligns one owner's connections with the user in Keycloak.
func (s *Service) checkOwner(ctx context.Context, kc *keycloak.Client, owner string) error {
	u, err := kc.GetUser(ctx, owner)
	switch {
	case errors.Is(err, keycloak.ErrNotFound):
		return s.revokeOwner(ctx, owner, "user_deleted")
	case err != nil:
		return err
	case u.Enabled:
		return s.restoreOwner(ctx, owner)
	default:
		return s.suspendOwner(ctx, owner)
	}
}

func (s *Service) suspendOwner(ctx context.Context, owner string) error {
	return s.st.InTx(ctx, func(tx store.Repo) error {
		conns, err := tx.SuspendOwner(ctx, owner)
		if err != nil {
			return err
		}
		for _, c := range conns {
			if err := tx.InsertEvent(ctx, "connection.suspended", c.ID, c.OAuthClient,
				s.eventPayload("connection.suspended", c, "owner_disabled")); err != nil {
				return err
			}
			if err := tx.InsertAudit(ctx, store.Audit{Caller: syncActor, UserID: owner, ConnectionID: c.ID,
				Action: "connection.suspend", Outcome: "success", Reason: "owner_disabled"}); err != nil {
				return err
			}
		}
		return nil
	})
}

// restoreOwner returns suspended connections to their previous state. The
// event is connection.restored; its status says whether the connection is
// active again or still needs re-authorization. A connection on an OAuth
// client that is not configured stays suspended; one suspended for that
// reason is restored, with reason oauth_client_configured, once its client
// is configured again.
func (s *Service) restoreOwner(ctx context.Context, owner string) error {
	return s.st.InTx(ctx, func(tx store.Repo) error {
		before, err := tx.ConnectionsOfOwner(ctx, owner)
		if err != nil {
			return err
		}
		lastError := map[string]string{}
		for _, c := range before {
			if c.LastError != nil {
				lastError[c.ID] = *c.LastError
			}
		}
		conns, err := tx.RestoreOwner(ctx, owner, s.configuredClients())
		if err != nil {
			return err
		}
		for _, c := range conns {
			reason := "owner_enabled"
			if lastError[c.ID] == store.ReasonClientNotConfigured {
				reason = "oauth_client_configured"
			}
			if err := tx.InsertEvent(ctx, "connection.restored", c.ID, c.OAuthClient,
				s.eventPayload("connection.restored", c, reason)); err != nil {
				return err
			}
			if err := tx.InsertAudit(ctx, store.Audit{Caller: syncActor, UserID: owner, ConnectionID: c.ID,
				Action: "connection.restore", Outcome: "success", Reason: reason}); err != nil {
				return err
			}
		}
		return nil
	})
}

func (s *Service) revokeOwner(ctx context.Context, owner, reason string) error {
	conns, err := s.st.Repo().ConnectionsOfOwner(ctx, owner)
	if err != nil {
		return err
	}
	for _, c := range conns {
		if err := s.revoke(ctx, c, reason, syncActor); err != nil {
			return err
		}
	}
	return nil
}

// revoke revokes a connection at the provider, deletes it with its encrypted
// data and records connection.revoked (flow 5.6). The provider call runs
// outside any transaction. If the provider cannot be reached, the
// connection is deleted all the same: Arcanum can no longer use it, and the
// failure is in the audit log so the grant can be removed later. The same
// holds when the connection's OAuth client is not configured: the audit
// outcome is then provider_revoke_skipped.
func (s *Service) revoke(ctx context.Context, c *store.Connection, reason, actor string) error {
	revokeOutcome := "success"
	if a, err := s.adapter(c.OAuthClient); err != nil {
		// No adapter, no provider call: the grant stays at the provider until
		// the user removes it there, or it expires unused.
		revokeOutcome = "provider_revoke_skipped"
		s.log.Warn("provider revocation skipped: OAuth client not configured", "connection", c.ID, "oauth_client", c.OAuthClient)
	} else if rt, err := s.refreshTokenOf(c); err != nil {
		revokeOutcome = "decrypt_failed"
	} else if err := a.Revoke(ctx, rt); err != nil {
		revokeOutcome = "provider_revoke_failed"
		s.log.Warn("provider revocation failed", "connection", c.ID, "err", err)
	}
	return s.st.InTx(ctx, func(tx store.Repo) error {
		deleted, err := tx.DeleteConnection(ctx, c.ID)
		if err != nil || !deleted {
			return err
		}
		gone := *c
		gone.Status = "revoked"
		if err := tx.InsertEvent(ctx, "connection.revoked", c.ID, c.OAuthClient,
			s.eventPayload("connection.revoked", &gone, reason)); err != nil {
			return err
		}
		return tx.InsertAudit(ctx, store.Audit{Caller: actor, UserID: c.OwnerID, ConnectionID: c.ID,
			Action: "connection.revoke", Outcome: revokeOutcome, Reason: reason})
	})
}

func (s *Service) refreshTokenOf(c *store.Connection) (secret.RefreshToken, error) {
	ref := rowRef(c)
	dk, err := s.keys.UnwrapDataKey(ref, c.KeyVersion, c.DataKey)
	if err != nil {
		return secret.RefreshToken{}, err
	}
	defer dk.Wipe()
	pt, err := dk.Decrypt(ref, crypto.FieldRefreshToken, c.RefreshToken)
	if err != nil {
		return secret.RefreshToken{}, err
	}
	defer clear(pt)
	return secret.NewRefreshToken(string(pt)), nil
}

// Revoke is DELETE /connections/{id} (section 6.6): by the owner with their
// JWT, or by a caller with may_revoke. Visibility applies (R8).
func (s *Service) Revoke(ctx context.Context, c *auth.Caller, u *auth.User, id string) error {
	conn, err := s.st.Repo().Connection(ctx, id)
	// Not found or outside visibility: 404 (section 6.6). A
	// repeated DELETE therefore answers 404; the effect is the same.
	if errors.Is(err, store.ErrNotFound) {
		return Err("connection_not_found")
	}
	if err != nil {
		return err
	}
	if !slices.Contains(s.cfg.OAuthClientsOf(c.Def), conn.OAuthClient) {
		return Err("connection_not_found")
	}
	reason := "revoked_by_caller"
	switch {
	case u != nil && u.Sub == conn.OwnerID && conn.OwnerType == "user":
		reason = "revoked_by_owner"
	case u != nil:
		s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, ConnectionID: id,
			Action: "connection.revoke", Outcome: "denied", Reason: "owner_mismatch"})
		return Err("owner_mismatch")
	case !c.Def.MayRevoke:
		return Err("invalid_user_token")
	}
	return s.revoke(ctx, conn, reason, c.Def.ID)
}

// AuditDenied records a refusal decided before the service is reached, such
// as a user JWT with the act claim (T12).
func (s *Service) AuditDenied(ctx context.Context, caller, user, action, reason string) {
	s.audit(ctx, store.Audit{Caller: caller, UserID: user, Action: action, Outcome: "denied", Reason: reason})
}
