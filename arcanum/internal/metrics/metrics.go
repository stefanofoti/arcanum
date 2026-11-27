// Package metrics keeps the counters and gauges of design section 9.10 and
// writes them in the Prometheus text format. No label ever holds a token, a
// user id or an e-mail address: labels name callers, outcomes and states.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
)

// Registry holds counters, and gauges read when the page is written.
type Registry struct {
	mu       sync.Mutex
	help     map[string]string
	counters map[string]map[string]float64 // name -> label string -> value
	gauges   []func() []Sample
}

// Sample is one gauge value with its labels (pairs: key, value, ...).
type Sample struct {
	Name   string
	Labels []string
	Value  float64
	Help   string
}

// New returns an empty registry.
func New() *Registry {
	return &Registry{help: map[string]string{}, counters: map[string]map[string]float64{}}
}

// Describe sets the help text of a metric.
func (r *Registry) Describe(name, help string) {
	r.mu.Lock()
	r.help[name] = help
	r.mu.Unlock()
}

func labelString(kv []string) string {
	if len(kv) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteByte('{')
	for i := 0; i+1 < len(kv); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, "%s=%q", kv[i], kv[i+1])
	}
	b.WriteByte('}')
	return b.String()
}

// Inc adds one to a counter. labels are key, value pairs.
func (r *Registry) Inc(name string, labels ...string) { r.Add(name, 1, labels...) }

// Add adds n to a counter.
func (r *Registry) Add(name string, n float64, labels ...string) {
	if r == nil {
		return
	}
	ls := labelString(labels)
	r.mu.Lock()
	defer r.mu.Unlock()
	m := r.counters[name]
	if m == nil {
		m = map[string]float64{}
		r.counters[name] = m
	}
	m[ls] += n
}

// Value reads a counter (for tests).
func (r *Registry) Value(name string, labels ...string) float64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counters[name][labelString(labels)]
}

// Gauges registers a function that returns the gauge samples when the page is written.
func (r *Registry) Gauges(f func() []Sample) {
	r.mu.Lock()
	r.gauges = append(r.gauges, f)
	r.mu.Unlock()
}

// Write writes every metric, sorted, in the Prometheus text format.
func (r *Registry) Write(w io.Writer) error {
	r.mu.Lock()
	gaugeFns := append([]func() []Sample(nil), r.gauges...)
	type line struct {
		name, labels string
		v            float64
		counter      bool
	}
	var lines []line
	for name, m := range r.counters {
		for ls, v := range m {
			lines = append(lines, line{name, ls, v, true})
		}
	}
	help := map[string]string{}
	for k, v := range r.help {
		help[k] = v
	}
	r.mu.Unlock()
	for _, f := range gaugeFns {
		for _, s := range f() {
			lines = append(lines, line{s.Name, labelString(s.Labels), s.Value, false})
			if s.Help != "" {
				help[s.Name] = s.Help
			}
		}
	}
	sort.Slice(lines, func(i, j int) bool {
		if lines[i].name != lines[j].name {
			return lines[i].name < lines[j].name
		}
		return lines[i].labels < lines[j].labels
	})
	prev := ""
	for _, l := range lines {
		if l.name != prev {
			if h := help[l.name]; h != "" {
				if _, err := fmt.Fprintf(w, "# HELP %s %s\n", l.name, h); err != nil {
					return err
				}
			}
			typ := "gauge"
			if l.counter {
				typ = "counter"
			}
			if _, err := fmt.Fprintf(w, "# TYPE %s %s\n", l.name, typ); err != nil {
				return err
			}
			prev = l.name
		}
		if _, err := fmt.Fprintf(w, "%s%s %v\n", l.name, l.labels, l.v); err != nil {
			return err
		}
	}
	return nil
}

// Handler serves the page for a scrape.
func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		_ = r.Write(w)
	})
}
