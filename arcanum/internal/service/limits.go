package service

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/metrics"
	"github.com/stefanofoti/arcanum/arcanum/internal/provider"
	"github.com/stefanofoti/arcanum/arcanum/internal/ratelimit"
	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
)

// limits holds the token buckets of OP4, all in process.
type limits struct {
	requests  *ratelimit.Bucket            // the whole caller listener
	tokens    map[string]*ratelimit.Bucket // POST /tokens, per caller
	authorize *ratelimit.Keyed             // per (caller, user)
	refresh   *ratelimit.Keyed             // provider refreshes, per connection
	providers map[string]*ratelimit.Semaphore
}

func (s *Service) initLimits() {
	rl := s.cfg.RateLimits
	now := time.Now()
	s.lim = &limits{
		requests:  ratelimit.New(float64(rl.RequestsPerSecond), rl.RequestsPerSecond, now),
		tokens:    map[string]*ratelimit.Bucket{},
		authorize: ratelimit.NewKeyed(float64(rl.AuthorizePerMinute)/60, rl.AuthorizePerMinute, nil),
		refresh:   ratelimit.NewKeyed(1/rl.RefreshRefill.Seconds(), rl.RefreshBurst, nil),
		providers: map[string]*ratelimit.Semaphore{},
	}
	for i := range s.cfg.Callers {
		cl := &s.cfg.Callers[i]
		rate, burst := s.cfg.TokenLimit(cl)
		s.lim.tokens[cl.ID] = ratelimit.New(rate, burst, now)
	}
	// One semaphore per provider, shared by its OAuth clients; every adapter
	// goes through it.
	for id, a := range s.adapters {
		oc, ok := s.cfg.OAuthClient(id)
		if !ok {
			continue
		}
		sem := s.lim.providers[oc.Provider]
		if sem == nil {
			sem = ratelimit.NewSemaphore(rl.ProviderConcurrency)
			s.lim.providers[oc.Provider] = sem
		}
		s.adapters[id] = &limitedAdapter{Adapter: a, sem: sem}
	}
}

// limited builds the 429 of a limit and counts it. It is what the alert on any
// 429 in production reads.
func (s *Service) limited(limit, caller string, wait time.Duration) *Error {
	s.metrics.Inc("arcanum_rate_limited_total", "limit", limit, "caller", caller)
	e := Err("rate_limited").With("limit", limit)
	e.RetryAfter = wait
	return e
}

// AllowRequest takes one place of the per-process limit.
func (s *Service) AllowRequest() error {
	if ok, wait := s.lim.requests.Allow(time.Now()); !ok {
		return s.limited("requests", "", wait)
	}
	return nil
}

func (s *Service) allowTokens(caller string) error {
	if b := s.lim.tokens[caller]; b != nil {
		if ok, wait := b.Allow(time.Now()); !ok {
			return s.limited("tokens", caller, wait)
		}
	}
	return nil
}

func (s *Service) allowAuthorize(caller, user string) error {
	if ok, wait := s.lim.authorize.Allow(caller + "\x00" + user); !ok {
		return s.limited("authorize", caller, wait)
	}
	return nil
}

// errRefreshLimited says that a connection has used its provider refreshes.
var errRefreshLimited = errors.New("provider refresh limit of the connection")

// limitedAdapter makes every call to a provider wait for a place among the
// concurrent calls allowed to that provider (OP4).
type limitedAdapter struct {
	provider.Adapter
	sem *ratelimit.Semaphore
}

func (l *limitedAdapter) enter(ctx context.Context) error {
	if !l.sem.Acquire(ctx.Done()) {
		// Waited for a place until the request ended: the provider is busy.
		return &provider.Error{Kind: provider.KindUnavailable, Code: "provider_busy"}
	}
	return nil
}

func (l *limitedAdapter) ExchangeCode(ctx context.Context, code, verifier string) (*provider.Tokens, error) {
	if err := l.enter(ctx); err != nil {
		return nil, err
	}
	defer l.sem.Release()
	return l.Adapter.ExchangeCode(ctx, code, verifier)
}

func (l *limitedAdapter) Refresh(ctx context.Context, rt secret.RefreshToken) (*provider.Tokens, error) {
	if err := l.enter(ctx); err != nil {
		return nil, err
	}
	defer l.sem.Release()
	return l.Adapter.Refresh(ctx, rt)
}

func (l *limitedAdapter) Revoke(ctx context.Context, rt secret.RefreshToken) error {
	if err := l.enter(ctx); err != nil {
		return err
	}
	defer l.sem.Release()
	return l.Adapter.Revoke(ctx, rt)
}

// Metrics is the registry of section 9.10, written by the metrics listener.
func (s *Service) Metrics() *metrics.Registry { return s.metrics }

// knownProviderCodes keeps the label of refresh failures to a fixed set: the
// provider chooses the code, and a label must not follow it.
var knownProviderCodes = map[string]bool{
	"invalid_grant": true, "interaction_required": true, "admin_policy_enforced": true, "invalid_client": true,
	"unauthorized_client": true, "invalid_scope": true, "timeout": true, "transport": true, "unexpected_response": true,
	"provider_busy": true,
}

func codeLabel(code string) string {
	if knownProviderCodes[code] {
		return code
	}
	return "other"
}

func (s *Service) initMetrics() {
	m := metrics.New()
	s.metrics = m
	m.Describe("arcanum_token_releases_total", "POST /tokens decisions per caller and outcome (success, or the refusal code)")
	m.Describe("arcanum_rate_limited_total", "Requests answered 429, per limit and caller")
	m.Describe("arcanum_provider_refresh_total", "Provider refreshes by outcome and provider code")
	m.Gauges(func() []metrics.Sample {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var out []metrics.Sample
		if rows, err := s.st.Pool().Query(ctx, `SELECT status, count(*) FROM connections GROUP BY status`); err == nil {
			seen := map[string]bool{}
			for rows.Next() {
				var st string
				var n float64
				if rows.Scan(&st, &n) == nil {
					seen[st] = true
					out = append(out, metrics.Sample{Name: "arcanum_connections", Labels: []string{"status", st}, Value: n,
						Help: "Connections by status"})
				}
			}
			rows.Close()
			for _, st := range []string{"active", "needs_reauth", "suspended"} {
				if !seen[st] {
					out = append(out, metrics.Sample{Name: "arcanum_connections", Labels: []string{"status", st}, Value: 0})
				}
			}
		}
		if unknown, err := s.unknownClients(ctx); err == nil {
			for id, n := range unknown {
				out = append(out, metrics.Sample{Name: "arcanum_connections_unknown_client", Labels: []string{"oauth_client", id}, Value: float64(n),
					Help: "Connections whose OAuth client id is not in the configuration: no refresh or provider revocation is possible"})
			}
		}
		if ks, err := s.KeyStatus(ctx); err == nil {
			for v, n := range ks {
				out = append(out, metrics.Sample{Name: "arcanum_rows_per_master_key_version", Labels: []string{"version", itoa(v)}, Value: float64(n),
					Help: "Rows that hold a data key, per master-key version: the progress of a rotation"})
			}
		}
		if d, _, err := s.st.Repo().SyncTimes(ctx); err == nil {
			age := -1.0
			if !d.IsZero() {
				age = time.Since(d).Seconds()
			}
			out = append(out, metrics.Sample{Name: "arcanum_keycloak_sync_age_seconds", Value: age,
				Help: "Seconds since the last completed one-minute Keycloak check; -1 if none yet"})
		}
		// Active release pauses (section 9.10): the instance and each caller.
		paused := map[string]float64{"instance": 0}
		for i := range s.cfg.Callers {
			paused["caller:"+s.cfg.Callers[i].ID] = 0
		}
		if ps, err := s.st.Repo().Pauses(ctx); err == nil {
			for _, p := range ps {
				paused[pauseView(p).Scope] = 1
			}
		}
		for scope, v := range paused {
			out = append(out, metrics.Sample{Name: "arcanum_release_paused", Labels: []string{"scope", scope}, Value: v,
				Help: "1 while an operator has paused token release for the scope (the instance, or one caller)"})
		}
		for name, sem := range s.lim.providers {
			out = append(out, metrics.Sample{Name: "arcanum_provider_calls_in_flight", Labels: []string{"provider", name}, Value: float64(sem.InUse()),
				Help: "Calls waiting on or running at a provider"})
		}
		return out
	})
}

func itoa(n int) string { return strconv.Itoa(n) }
