// Package config loads and validates the Arcanum configuration (design section 4.5).
//
// Decoding is strict: an unknown field is an error. Validate returns every
// problem it finds, each naming the entry, so one run shows them all.
//
// Load replaces ${NAME} with the environment variable NAME before decoding,
// so one template serves every instance, filled from the instance's values
// file (R27: host names, issuer, client ids). A variable
// that is not set is an error. Secrets never go through the environment: the
// file names them by path (`*_file`).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the whole configuration file.
type Config struct {
	Server   Server   `yaml:"server"`
	Database Database `yaml:"database"`

	// The Keycloak realm of this instance: the only issuer trusted (R25).
	Issuer  string `yaml:"issuer"`
	JWKSURL string `yaml:"jwks_url"` // optional; default: issuer + /protocol/openid-connect/certs
	// The sync client of section 4.3a, in the same realm.
	KeycloakSyncClientID         string `yaml:"keycloak_sync_client_id"` // default arcanum-sync
	KeycloakSyncClientSecretFile string `yaml:"keycloak_sync_client_secret_file"`
	KeycloakTokenURL             string `yaml:"keycloak_token_url"` // default: issuer + /protocol/openid-connect/token
	KeycloakAdminURL             string `yaml:"keycloak_admin_url"` // default: issuer with /realms/ replaced by /admin/realms/

	OAuthClients []OAuthClient `yaml:"oauth_clients"`
	Integrations []Integration `yaml:"integrations"`
	Callers      []Caller      `yaml:"callers"`
	Keys         Keys          `yaml:"keys"`
	RateLimits   RateLimits    `yaml:"rate_limits"`

	KeycloakSync KeycloakSync `yaml:"keycloak_sync"`

	SuspensionMaxDays  int `yaml:"suspension_max_days"`
	AuditRetentionDays int `yaml:"audit_retention_days"`
}

// Server holds listener settings. The public listener serves only the OAuth
// callback and health checks, behind the reverse proxy. The caller listener
// is plain HTTP on the instance's internal network and is never published
// (R24); every call on it still carries a service token.
type Server struct {
	PublicURL     string `yaml:"public_url"`     // e.g. https://arcanum.example.ch; the callback is PublicURL + /v1/oauth/callback
	PublicListen  string `yaml:"public_listen"`  // e.g. :8080
	CallersListen string `yaml:"callers_listen"` // e.g. :8443
	MetricsListen string `yaml:"metrics_listen"` // optional, e.g. ":9090": the metrics of section 9.10, on the internal network, no credential
	AdminSocket   string `yaml:"admin_socket"`   // default /run/arcanum/admin.sock; mode 0600, never a network port (section 4.8)
}

// Database holds the Postgres connection settings.
type Database struct {
	URL          string `yaml:"url"`           // without password
	PasswordFile string `yaml:"password_file"` // optional
	MaxConns     int32  `yaml:"max_conns"`
}

// KeycloakSync sets the intervals of the user-state checks of section 4.3a.
// The design values are the defaults; shorter values are for the prototype.
type KeycloakSync struct {
	DisabledInterval time.Duration `yaml:"disabled_interval"` // default 1m
	FullInterval     time.Duration `yaml:"full_interval"`     // default 1h
}

// OAuthClient is a client registered with a provider.
type OAuthClient struct {
	ID               string     `yaml:"id"`
	Provider         string     `yaml:"provider"`
	ClientID         string     `yaml:"client_id"`
	ClientSecretFile string     `yaml:"client_secret_file"`
	Endpoints        *Endpoints `yaml:"endpoints"` // optional override, for the provider mock only
}

// Endpoints overrides the provider's well-known endpoints.
type Endpoints struct {
	Authorize string `yaml:"authorize"`
	Token     string `yaml:"token"`
	Revoke    string `yaml:"revoke"`
}

// Integration is a named set of scopes on an OAuth client.
type Integration struct {
	ID          string   `yaml:"id"`
	OAuthClient string   `yaml:"oauth_client"`
	Scopes      []string `yaml:"scopes"`
	OwnerTypes  []string `yaml:"owner_types"`
}

// Caller is a service with its own credential: a Keycloak client with a
// service account in the realm of the instance.
type Caller struct {
	ID                 string            `yaml:"id"`
	Integrations       []string          `yaml:"integrations"`
	UserTokenAudiences []string          `yaml:"user_token_audiences"`
	MayDelegateTo      []string          `yaml:"may_delegate_to"`
	MayRevoke          bool              `yaml:"may_revoke"`
	RequiresDelegation bool              `yaml:"requires_delegation"`
	ReturnURLs         []string          `yaml:"return_urls"` // exact match (R9); none for a caller with requires_delegation
	RateLimits         *CallerRateLimits `yaml:"rate_limits"`
}

// RateLimits holds the in-process limits of OP4. Every value is optional; the
// default is the value of the design. A caller may override its own two token
// values (Caller.RateLimits).
type RateLimits struct {
	RequestsPerSecond   int           `yaml:"requests_per_second"`  // per process, caller listener: 500
	TokensPerSecond     float64       `yaml:"tokens_per_second"`    // POST /tokens per caller: 50
	TokensBurst         int           `yaml:"tokens_burst"`         // 100
	AuthorizePerMinute  int           `yaml:"authorize_per_minute"` // per (caller, user): 10
	RefreshBurst        int           `yaml:"refresh_burst"`        // provider refreshes per connection: 3 ...
	RefreshRefill       time.Duration `yaml:"refresh_refill"`       // ... refilled one every 5 minutes
	ProviderConcurrency int           `yaml:"provider_concurrency"` // concurrent calls per provider: 32
}

// CallerRateLimits overrides the POST /tokens bucket of one caller.
type CallerRateLimits struct {
	TokensPerSecond float64 `yaml:"tokens_per_second"`
	TokensBurst     int     `yaml:"tokens_burst"`
}

// TokenLimit returns the POST /tokens rate and burst of the caller.
func (c *Config) TokenLimit(cl *Caller) (float64, int) {
	rate, burst := c.RateLimits.TokensPerSecond, c.RateLimits.TokensBurst
	if o := cl.RateLimits; o != nil {
		if o.TokensPerSecond > 0 {
			rate = o.TokensPerSecond
		}
		if o.TokensBurst > 0 {
			burst = o.TokensBurst
		}
	}
	return rate, burst
}

// Keys lists the master-key versions (section 4.7). The template is the same
// in every instance, so it holds no key version: the values file of the
// instance sets the active version and the versions still read, and
// MasterKeyFile names the file of each one by its version. A rotation on one
// instance changes that instance's values file and nothing else (decision 42).
type Keys struct {
	ActiveMasterKey   int    `yaml:"active_master_key"`
	MasterKeyVersions []int  `yaml:"master_key_versions"`
	MasterKeyFile     string `yaml:"master_key_file"` // contains {version}

	// MasterKeys is derived from the three fields above.
	MasterKeys []MasterKey `yaml:"-"`
}

// MasterKey is one master-key version, held in a Docker secret.
type MasterKey struct {
	Version int    `yaml:"version"`
	File    string `yaml:"file"`
}

// Load reads and strictly decodes a configuration file, then validates it.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	raw, err = ExpandEnv(raw, os.LookupEnv)
	if err != nil {
		return nil, err
	}
	return Parse(raw)
}

var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// ExpandEnv replaces every ${NAME} in raw with the value lookup returns for
// NAME. Only that form is expanded; any other dollar sign is kept as it is.
// Every name that lookup does not know is reported, in one error.
func ExpandEnv(raw []byte, lookup func(string) (string, bool)) ([]byte, error) {
	missing := map[string]bool{}
	out := envRef.ReplaceAllFunc(raw, func(m []byte) []byte {
		name := string(envRef.FindSubmatch(m)[1])
		v, ok := lookup(name)
		if !ok {
			missing[name] = true
			return m
		}
		return []byte(v)
	})
	if len(missing) > 0 {
		names := make([]string, 0, len(missing))
		for n := range missing {
			names = append(names, n)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("environment variables not set: %s", strings.Join(names, ", "))
	}
	return out, nil
}

// Parse strictly decodes and validates a configuration document.
func Parse(raw []byte) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	c.ApplyDefaults()
	c.Keys.expand()
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// expand derives MasterKeys from the versions and the file pattern. A
// configuration that fills MasterKeys itself (tests) is left as it is.
func (k *Keys) expand() {
	if len(k.MasterKeys) > 0 {
		return
	}
	for _, v := range k.MasterKeyVersions {
		k.MasterKeys = append(k.MasterKeys, MasterKey{Version: v, File: strings.ReplaceAll(k.MasterKeyFile, "{version}", strconv.Itoa(v))})
	}
}

// ApplyDefaults fills the values a configuration file may leave out (Load
// calls it). Tests that build a Config in code call it themselves.
func (c *Config) ApplyDefaults() {
	rl := &c.RateLimits
	if rl.RequestsPerSecond == 0 {
		rl.RequestsPerSecond = 500
	}
	if rl.TokensPerSecond == 0 {
		rl.TokensPerSecond = 50
	}
	if rl.TokensBurst == 0 {
		rl.TokensBurst = 100
	}
	if rl.AuthorizePerMinute == 0 {
		rl.AuthorizePerMinute = 10
	}
	if rl.RefreshBurst == 0 {
		rl.RefreshBurst = 3
	}
	if rl.RefreshRefill == 0 {
		rl.RefreshRefill = 5 * time.Minute
	}
	if rl.ProviderConcurrency == 0 {
		rl.ProviderConcurrency = 32
	}
	if c.Server.AdminSocket == "" {
		c.Server.AdminSocket = "/run/arcanum/admin.sock"
	}
	if c.SuspensionMaxDays == 0 {
		c.SuspensionMaxDays = 30
	}
	if c.AuditRetentionDays == 0 {
		c.AuditRetentionDays = 400
	}
	if c.KeycloakSync.DisabledInterval == 0 {
		c.KeycloakSync.DisabledInterval = time.Minute
	}
	if c.KeycloakSync.FullInterval == 0 {
		c.KeycloakSync.FullInterval = time.Hour
	}
	if c.Database.MaxConns == 0 {
		c.Database.MaxConns = 10
	}
	iss := strings.TrimRight(c.Issuer, "/")
	if c.JWKSURL == "" && iss != "" {
		c.JWKSURL = iss + "/protocol/openid-connect/certs"
	}
	if c.KeycloakTokenURL == "" && iss != "" {
		c.KeycloakTokenURL = iss + "/protocol/openid-connect/token"
	}
	if c.KeycloakAdminURL == "" && iss != "" {
		c.KeycloakAdminURL = strings.Replace(iss, "/realms/", "/admin/realms/", 1)
	}
	if c.KeycloakSyncClientID == "" {
		c.KeycloakSyncClientID = "arcanum-sync"
	}
}

// Validate checks the rules of section 4.5. It does not read secret files;
// key files are checked when the key ring is loaded.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if c.Server.PublicURL == "" || !isHTTPS(c.Server.PublicURL) {
		add("server.public_url: must be an https URL")
	}
	if !isHTTPS(c.Issuer) {
		add("issuer: must be an https URL")
	}
	if c.KeycloakSyncClientSecretFile == "" {
		add("keycloak_sync_client_secret_file: is required (section 4.3a)")
	}

	clients := map[string]OAuthClient{}
	for _, oc := range c.OAuthClients {
		if oc.ID == "" {
			add("oauth_clients: entry without id")
			continue
		}
		if _, dup := clients[oc.ID]; dup {
			add("oauth_clients.%s: duplicate id", oc.ID)
		}
		clients[oc.ID] = oc
		if oc.Provider != "google" {
			add("oauth_clients.%s: unknown provider %q (version 1: google)", oc.ID, oc.Provider)
		}
		if oc.ClientID == "" || oc.ClientSecretFile == "" {
			add("oauth_clients.%s: client_id and client_secret_file are required", oc.ID)
		}
	}

	integrations := map[string]Integration{}
	for _, in := range c.Integrations {
		if _, dup := integrations[in.ID]; dup {
			add("integrations.%s: duplicate id", in.ID)
		}
		integrations[in.ID] = in
		if _, ok := clients[in.OAuthClient]; !ok {
			add("integrations.%s: oauth_client %q does not exist", in.ID, in.OAuthClient)
		}
		if len(in.Scopes) == 0 {
			add("integrations.%s: no scopes", in.ID)
		}
		for _, ot := range in.OwnerTypes {
			if ot != "user" && ot != "tenant" {
				add("integrations.%s: unknown owner type %q", in.ID, ot)
			}
		}
		if len(in.OwnerTypes) == 0 {
			add("integrations.%s: no owner_types", in.ID)
		}
	}

	callers := map[string]Caller{}
	for _, cl := range c.Callers {
		if _, dup := callers[cl.ID]; dup {
			add("callers.%s: duplicate id", cl.ID)
		}
		callers[cl.ID] = cl
		for _, in := range cl.Integrations {
			if _, ok := integrations[in]; !ok {
				add("callers.%s: integration %q does not exist", cl.ID, in)
			}
		}
		if !cl.RequiresDelegation && len(cl.UserTokenAudiences) == 0 {
			add("callers.%s: user_token_audiences is required unless requires_delegation is set", cl.ID)
		}
		if cl.RequiresDelegation && len(cl.ReturnURLs) > 0 {
			add("callers.%s: a caller with requires_delegation has no return URLs", cl.ID)
		}
		for _, u := range cl.ReturnURLs {
			if err := checkReturnURL(u); err != nil {
				add("callers.%s: return URL %q: %v", cl.ID, u, err)
			}
		}
	}
	for _, cl := range c.Callers {
		for _, d := range cl.MayDelegateTo {
			t, ok := callers[d]
			if !ok {
				add("callers.%s: may_delegate_to names undefined caller %q", cl.ID, d)
			} else if !t.RequiresDelegation {
				add("callers.%s: may_delegate_to names %q, which does not have requires_delegation", cl.ID, d)
			}
		}
	}

	if len(c.Keys.MasterKeyVersions) > 0 && !strings.Contains(c.Keys.MasterKeyFile, "{version}") {
		add("keys.master_key_file: must contain {version}")
	}
	versions := map[int]bool{}
	for _, k := range c.Keys.MasterKeys {
		if k.Version <= 0 {
			add("keys.master_key_versions: version must be positive")
		}
		if versions[k.Version] {
			add("keys.master_key_versions: duplicate version %d", k.Version)
		}
		versions[k.Version] = true
		if k.File == "" {
			add("keys.master_key_file: no file for version %d", k.Version)
		}
	}
	if !versions[c.Keys.ActiveMasterKey] {
		add("keys.active_master_key: version %d is not in master_key_versions", c.Keys.ActiveMasterKey)
	}
	rl := c.RateLimits
	if rl.RequestsPerSecond < 0 || rl.TokensPerSecond < 0 || rl.TokensBurst < 0 || rl.AuthorizePerMinute < 0 ||
		rl.RefreshBurst < 0 || rl.RefreshRefill < 0 || rl.ProviderConcurrency < 0 {
		add("rate_limits: a limit cannot be negative")
	}
	for _, cl := range c.Callers {
		if o := cl.RateLimits; o != nil && (o.TokensPerSecond < 0 || o.TokensBurst < 0) {
			add("callers.%s.rate_limits: a limit cannot be negative", cl.ID)
		}
	}
	if c.KeycloakSync.DisabledInterval < 5*time.Second || c.KeycloakSync.FullInterval < c.KeycloakSync.DisabledInterval {
		add("keycloak_sync: disabled_interval must be at least 5s and full_interval at least disabled_interval")
	}
	if c.SuspensionMaxDays <= 0 || time.Duration(c.SuspensionMaxDays)*24*time.Hour >= 150*24*time.Hour {
		add("suspension_max_days: must be between 1 and 149 (Google expires unused refresh tokens after six months)")
	}
	return errors.Join(errs...)
}

func isHTTPS(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// checkReturnURL applies R9: https, no query, no fragment.
func checkReturnURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" {
		return errors.New("must be an absolute https URL")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") {
		return errors.New("must have no query or fragment")
	}
	return nil
}

// --- Lookups used by the service -------------------------------------------

// Caller returns the caller definition.
func (c *Config) Caller(id string) (*Caller, bool) {
	for i := range c.Callers {
		if c.Callers[i].ID == id {
			return &c.Callers[i], true
		}
	}
	return nil, false
}

// Integration returns the integration definition.
func (c *Config) Integration(id string) (*Integration, bool) {
	for i := range c.Integrations {
		if c.Integrations[i].ID == id {
			return &c.Integrations[i], true
		}
	}
	return nil, false
}

// OAuthClient returns the OAuth client definition.
func (c *Config) OAuthClient(id string) (*OAuthClient, bool) {
	for i := range c.OAuthClients {
		if c.OAuthClients[i].ID == id {
			return &c.OAuthClients[i], true
		}
	}
	return nil, false
}

// HasIntegration reports whether the caller may use the integration.
func (cl *Caller) HasIntegration(id string) bool {
	for _, x := range cl.Integrations {
		if x == id {
			return true
		}
	}
	return false
}

// MayDelegate reports whether the caller may request a delegation to target.
func (cl *Caller) MayDelegate(target string) bool {
	for _, x := range cl.MayDelegateTo {
		if x == target {
			return true
		}
	}
	return false
}

// AcceptsAudience reports whether a user JWT audience is allowed for the caller.
func (cl *Caller) AcceptsAudience(aud []string) bool {
	for _, a := range aud {
		for _, x := range cl.UserTokenAudiences {
			if a == x {
				return true
			}
		}
	}
	return false
}

// AllowsOwnerType reports whether the integration allows the owner type.
func (in *Integration) AllowsOwnerType(t string) bool {
	for _, x := range in.OwnerTypes {
		if x == t {
			return true
		}
	}
	return false
}

// OAuthClientsOf returns the OAuth clients used by the caller's integrations (R8 visibility).
func (c *Config) OAuthClientsOf(cl *Caller) []string {
	seen := map[string]bool{}
	var out []string
	for _, id := range cl.Integrations {
		if in, ok := c.Integration(id); ok && !seen[in.OAuthClient] {
			seen[in.OAuthClient] = true
			out = append(out, in.OAuthClient)
		}
	}
	return out
}

// IntegrationsOnClient returns the integrations defined on an OAuth client.
func (c *Config) IntegrationsOnClient(oauthClient string) []*Integration {
	var out []*Integration
	for i := range c.Integrations {
		if c.Integrations[i].OAuthClient == oauthClient {
			out = append(out, &c.Integrations[i])
		}
	}
	return out
}
