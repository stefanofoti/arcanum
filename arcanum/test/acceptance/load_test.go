//go:build load

// The concurrency load test of WP 2.18 (design 9.5, OP4). Built only with
// `-tags load`: `ci/arcanum-tests.sh --load`, or
//
//	go test -tags load -run TestLoad -v -timeout 30m ./test/acceptance
//
// It runs the service as the acceptance tests do, but with the production
// limits of OP4 (the defaults of section 4.5), a pool of 10 database
// connections and the 2-second transaction_timeout, served over real HTTP,
// with the provider mock answering each refresh in LOAD_PROVIDER_DELAY_MS
// (300 ms by default) and the background loop (keep-alive, Keycloak sync,
// re-wrap, purge) running. Callers send at a fixed rate, whatever the
// answers take (open loop), so a slow service shows as latency, not as a
// lower rate.
//
// The load is LOAD_FACTOR (5, OP4) times the expected peak, LOAD_PEAK
// tokens per second per caller (10 by default: an assumption until the
// owners give the real figure), from two callers: app1-backend with the
// user's JWT and app1-ingest, a delegated job, over LOAD_USERS connections
// (200).
//
//  1. steady:  LOAD_SECONDS (60) of cached tokens;
//  2. storm:   every access token expires at once, under the same load: one
//     provider call per connection, at most provider_concurrency (32) in
//     flight, no request lost;
//  3. above:   app1-ingest at twice its token limit for 10 s: 429 with
//     Retry-After for the excess, app1-backend untouched.
//
// LOAD_REPORT names a JSON file for the figures.
package acceptance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/config"
	"github.com/stefanofoti/arcanum/arcanum/internal/providermock"
)

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// loadResult gathers the answers of one phase.
type loadResult struct {
	Phase     string             `json:"phase"`
	Caller    string             `json:"caller"`
	Rate      float64            `json:"rate_per_second"`
	Sent      int                `json:"sent"`
	Status    map[string]int     `json:"status"`
	Latency   map[string]float64 `json:"latency_ms"`
	RetryOK   bool               `json:"retry_after_on_every_429"`
	latencies []time.Duration
	mu        sync.Mutex
}

func (r *loadResult) add(status int, retryAfter string, d time.Duration) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.Sent++
	r.Status[strconv.Itoa(status)]++
	r.latencies = append(r.latencies, d)
	if status == 429 && retryAfter == "" {
		r.RetryOK = false
	}
}

func (r *loadResult) finish() {
	slices.Sort(r.latencies)
	pct := func(p float64) float64 {
		if len(r.latencies) == 0 {
			return 0
		}
		i := int(p * float64(len(r.latencies)-1))
		return float64(r.latencies[i].Microseconds()) / 1000
	}
	r.Latency = map[string]float64{"p50": pct(0.50), "p95": pct(0.95), "p99": pct(0.99), "max": pct(1)}
}

func (r *loadResult) String() string {
	return fmt.Sprintf("%-7s %-13s %5.0f/s sent %6d  status %v  p50 %.1f ms  p95 %.1f ms  p99 %.1f ms  max %.1f ms",
		r.Phase, r.Caller, r.Rate, r.Sent, r.Status, r.Latency["p50"], r.Latency["p95"], r.Latency["p99"], r.Latency["max"])
}

func TestLoad(t *testing.T) {
	var (
		peak    = envInt("LOAD_PEAK", 10)
		factor  = envInt("LOAD_FACTOR", 5)
		users   = envInt("LOAD_USERS", 200)
		seconds = envInt("LOAD_SECONDS", 60)
		delay   = envInt("LOAD_PROVIDER_DELAY_MS", 300)
		rate    = float64(peak * factor)
	)
	// Production limits: zero values take the defaults of section 4.5. The
	// pool keeps the harness's 10, the default and the prototype's value.
	e := newEnv(t, func(c *config.Config) { c.RateLimits = config.RateLimits{}; c.ApplyDefaults() })
	e.svc.LeasePoll = 200 * time.Millisecond // the service default; the harness shortens it
	limits := e.cfg.RateLimits
	t.Logf("load: %d tokens/s per caller (%d x peak %d), %d connections, provider delay %d ms; limits: %v tokens/s per caller (burst %d), %d requests/s, provider concurrency %d, %d database connections",
		int(rate), factor, peak, users, delay, limits.TokensPerSecond, limits.TokensBurst, limits.RequestsPerSecond, limits.ProviderConcurrency, e.cfg.Database.MaxConns)
	if rate > limits.TokensPerSecond {
		t.Fatalf("%v tokens/s per caller is above the limit of OP4 (%v): the limit or the peak must change", rate, limits.TokensPerSecond)
	}

	// Seed: one connection per user, delegated to the job.
	start := time.Now()
	owners := make([]string, users)
	userJWT := make([]string, users)
	for i := range users {
		owners[i] = fmt.Sprintf("user-%04d", i)
		e.connect("realm-a", owners[i], owners[i]+"@gmail.test",
			[]map[string]any{{"caller": "app1-ingest", "integrations": []string{"drive-file"}}})
		userJWT[i] = e.userToken("realm-a", owners[i], "app1-api")
	}
	t.Logf("seeded %d connections in %s", users, time.Since(start).Round(time.Millisecond))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go e.svc.Run(ctx) // keep-alive, Keycloak sync, re-wrap and purge run under the load

	srv := httptest.NewServer(e.callers)
	defer srv.Close()
	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 1000, MaxConnsPerHost: 0}}
	// Service tokens are signed once: a backend caches its token too.
	svcToken := map[string]string{"app1-backend": e.serviceToken("realm-a", "app1-backend"), "app1-ingest": e.serviceToken("realm-a", "app1-ingest")}
	var seq atomic.Int64
	send := func(caller string, res *loadResult) {
		i := int(seq.Add(1)) % users
		body := map[string]any{"integration": "drive-file", "owner": map[string]string{"type": "user"}}
		req, _ := http.NewRequest("POST", srv.URL+"/v1/tokens", nil)
		if caller == "app1-backend" {
			req.Header.Set("X-User-Token", userJWT[i])
		} else {
			body["owner"] = map[string]string{"type": "user", "id": owners[i]}
		}
		b, _ := json.Marshal(body)
		req.Body = io.NopCloser(bytes.NewReader(b))
		req.ContentLength = int64(len(b))
		req.Header.Set("Authorization", "Bearer "+svcToken[caller])
		req.Header.Set("Content-Type", "application/json")
		t0 := time.Now()
		resp, err := client.Do(req)
		d := time.Since(t0)
		if err != nil {
			res.add(0, "", d)
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		res.add(resp.StatusCode, resp.Header.Get("Retry-After"), d)
	}
	// run sends at a fixed rate per caller for the duration, in open loop.
	run := func(phase string, dur time.Duration, rates map[string]float64) map[string]*loadResult {
		out := map[string]*loadResult{}
		var wg sync.WaitGroup
		for caller, r := range rates {
			res := &loadResult{Phase: phase, Caller: caller, Rate: r, Status: map[string]int{}, RetryOK: true}
			out[caller] = res
			wg.Add(1)
			go func() {
				defer wg.Done()
				tick := time.NewTicker(time.Duration(float64(time.Second) / r))
				defer tick.Stop()
				end := time.After(dur)
				var inner sync.WaitGroup
				for {
					select {
					case <-end:
						inner.Wait()
						return
					case <-tick.C:
						inner.Add(1)
						go func() { defer inner.Done(); send(caller, res) }()
					}
				}
			}()
		}
		wg.Wait()
		for _, r := range out {
			r.finish()
			t.Log(r)
		}
		return out
	}
	both := map[string]float64{"app1-backend": rate, "app1-ingest": rate}
	var report []*loadResult
	keep := func(m map[string]*loadResult) {
		for _, c := range []string{"app1-backend", "app1-ingest"} {
			if r := m[c]; r != nil {
				report = append(report, r)
			}
		}
	}
	allOK := func(m map[string]*loadResult) {
		t.Helper()
		for c, r := range m {
			if r.Status["200"] != r.Sent {
				t.Errorf("%s %s: %d of %d answered 200: %v", r.Phase, c, r.Status["200"], r.Sent, r.Status)
			}
		}
	}

	// 1. Steady load on cached tokens. The first request of each connection
	// already has a token from the consent, so no provider call is expected.
	e.mock.Configure(providermock.Settings{DelayMS: delay})
	before := e.mock.Stats().Refreshes
	steady := run("steady", time.Duration(seconds)*time.Second, both)
	keep(steady)
	allOK(steady)
	if n := e.mock.Stats().Refreshes - before; n != 0 {
		t.Errorf("steady: %d provider refreshes, want 0 (tokens are cached)", n)
	}
	for c, r := range steady {
		if r.Latency["p99"] > 250 {
			t.Errorf("steady %s: p99 %.1f ms above 250 ms", c, r.Latency["p99"])
		}
	}

	// 2. Every access token expires at once, under the same load.
	e.exec(`UPDATE connections SET access_token_expires_at = now() - interval '1 minute'`)
	before = e.mock.Stats().Refreshes
	storm := run("storm", 20*time.Second, both)
	keep(storm)
	allOK(storm)
	refreshes := e.mock.Stats().Refreshes - before
	maxInFlight := e.mock.Stats().MaxRefreshInFlight
	t.Logf("storm: %d provider refreshes for %d connections, at most %d in flight (limit %d)", refreshes, users, maxInFlight, limits.ProviderConcurrency)
	if refreshes != int64(users) {
		t.Errorf("storm: %d provider refreshes, want one per connection (%d)", refreshes, users)
	}
	if maxInFlight > int64(limits.ProviderConcurrency) {
		t.Errorf("storm: %d refreshes in flight, above the limit %d", maxInFlight, limits.ProviderConcurrency)
	}
	var timeouts int64
	_ = e.st.Pool().QueryRow(context.Background(),
		`SELECT count(*) FROM audit_log WHERE outcome NOT IN ('success', 'denied')`).Scan(&timeouts)
	if timeouts != 0 {
		t.Errorf("storm: %d audit rows with an error outcome", timeouts)
	}

	// 3. app1-ingest at twice its limit; app1-backend at the load rate.
	above := run("above", 10*time.Second, map[string]float64{"app1-backend": rate, "app1-ingest": 2 * limits.TokensPerSecond})
	keep(above)
	if r := above["app1-backend"]; r.Status["200"] != r.Sent {
		t.Errorf("above: app1-backend affected by the other caller's limit: %v", r.Status)
	}
	ing := above["app1-ingest"]
	// Over 10 s at 2 x limit: the limit lets about burst + 10 x limit through.
	allowed := float64(limits.TokensBurst) + 10*limits.TokensPerSecond
	if got := float64(ing.Status["200"]); got > allowed*1.1 || got < allowed*0.8 || ing.Status["429"] == 0 {
		t.Errorf("above: app1-ingest got %v; about %.0f answers 200 expected, the rest 429", ing.Status, allowed)
	}
	if !ing.RetryOK {
		t.Error("above: a 429 without Retry-After")
	}
	if n := ing.Sent - ing.Status["200"] - ing.Status["429"]; n != 0 {
		t.Errorf("above: %d answers neither 200 nor 429: %v", n, ing.Status)
	}

	st := e.st.Pool().Stat()
	t.Logf("database pool: max %d, acquire count %d, empty-acquire count %d, mean acquire wait %s",
		st.MaxConns(), st.AcquireCount(), st.EmptyAcquireCount(), (st.AcquireDuration() / time.Duration(max(1, st.AcquireCount()))).Round(time.Microsecond))

	if path := os.Getenv("LOAD_REPORT"); path != "" {
		b, _ := json.MarshalIndent(map[string]any{
			"date": time.Now().UTC().Format(time.RFC3339), "peak_per_caller": peak, "factor": factor, "connections": users,
			"provider_delay_ms": delay, "limits": limits, "database_max_conns": e.cfg.Database.MaxConns,
			"storm_refreshes": refreshes, "storm_max_in_flight": maxInFlight, "phases": report,
			"pool": map[string]any{"acquire_count": st.AcquireCount(), "empty_acquire_count": st.EmptyAcquireCount(), "acquire_duration_ms": st.AcquireDuration().Milliseconds()},
		}, "", "  ")
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Error(err)
		}
	}
}
