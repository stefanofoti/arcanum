package service

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

const keepAliveActor = "arcanum:keepalive"

// KeepAliveRound refreshes the connections that have gone a day without a
// refresh (section 5.4), so that a provider that expires unused grants (Google:
// six months) never does, and so that a grant the user withdrew is found by
// Arcanum before a job fails on it: the refresh that the provider rejects moves
// the connection to needs_reauth and records the event, as for any request.
//
// Only active connections are refreshed: a suspended one must not use its
// token (section 4.3), and one in needs_reauth cannot refresh. At most
// KeepAliveBatch run per round, oldest first, so the load is spread over the
// day. A refresh that fails for a reason that is not the user's is tried again
// after KeepAliveRetry, not at every round. The result is stored like that of
// any refresh; no token is released and no audit row is written for a success.
func (s *Service) KeepAliveRound(ctx context.Context) error {
	due, err := s.st.Repo().KeepAliveDue(ctx, s.KeepAlive, KeepAliveBatch)
	if err != nil {
		return err
	}
	now := time.Now()
	s.keepAliveMu.Lock()
	for id, at := range s.keepAliveTried { // forget old attempts
		if now.Sub(at) > KeepAliveRetry {
			delete(s.keepAliveTried, id)
		}
	}
	s.keepAliveMu.Unlock()
	for _, id := range due {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.keepAliveMu.Lock()
		_, recent := s.keepAliveTried[id]
		s.keepAliveMu.Unlock()
		if recent {
			continue
		}
		s.keepAliveOne(ctx, id)
	}
	return nil
}

func (s *Service) keepAliveOne(ctx context.Context, id string) {
	// One row must never stop the instance: a panic outside the refresh is
	// logged with the connection and the round goes on.
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("keep-alive panicked", "connection", id, "panic", fmt.Sprint(r), "stack", string(debug.Stack()))
			s.keepAliveMu.Lock()
			s.keepAliveTried[id] = time.Now()
			s.keepAliveMu.Unlock()
		}
	}()
	// One shared refresh per connection, as for a request (R5): the lease and
	// the single-flight make a request that arrives meanwhile wait for this one.
	_, err, _ := s.sf.Do(id, func() (v any, err error) {
		defer s.recoverRefresh(id, &err)
		wctx, cancel := context.WithTimeout(ctx, refreshWorkTimeout)
		defer cancel()
		// A minimum life no cached token has: the refresh is the point.
		return s.refresh(wctx, id, 365*24*time.Hour)
	})
	if err == nil {
		return
	}
	var e *Error
	reason := "internal_error"
	if errors.As(err, &e) {
		reason = e.Code
	}
	if reason != "reauth_required" {
		// The provider or the configuration, not the user: wait before trying again.
		s.keepAliveMu.Lock()
		s.keepAliveTried[id] = time.Now()
		s.keepAliveMu.Unlock()
	}
	s.log.Warn("keep-alive refresh failed", "connection", id, "reason", reason)
	s.audit(ctx, store.Audit{Caller: keepAliveActor, ConnectionID: id, Action: "connection.keepalive", Outcome: "failed", Reason: reason})
}
