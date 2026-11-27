package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

const valid = `
server: {public_url: "https://arcanum.example.ch", public_listen: ":8080", callers_listen: ":8443"}
database: {url: "postgres://arcanum@db/arcanum"}
issuer: https://auth.example.ch/realms/shared-instance
keycloak_sync_client_secret_file: /run/secrets/kc
oauth_clients:
  - {id: google-app1, provider: google, client_id: x, client_secret_file: /run/secrets/g}
integrations:
  - {id: drive-file, oauth_client: google-app1, scopes: [s], owner_types: [user]}
callers:
  - {id: app1-backend, integrations: [drive-file], user_token_audiences: [app1-api], may_delegate_to: [app1-ingest],
     return_urls: ["https://app1.example.ch/connections/result"]}
  - {id: app1-ingest, integrations: [drive-file], requires_delegation: true}
keys: {active_master_key: 2, master_key_versions: [1, 2], master_key_file: "/run/secrets/mk{version}"}
`

func TestValid(t *testing.T) {
	c, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	if c.SuspensionMaxDays != 30 || c.AuditRetentionDays != 400 {
		t.Fatal("defaults not applied")
	}
	if len(c.Keys.MasterKeys) != 2 || c.Keys.MasterKeys[1].File != "/run/secrets/mk2" {
		t.Fatalf("master keys not derived: %+v", c.Keys.MasterKeys)
	}
	if c.JWKSURL != "https://auth.example.ch/realms/shared-instance/protocol/openid-connect/certs" {
		t.Fatal("default JWKS URL")
	}
	if c.KeycloakAdminURL != "https://auth.example.ch/admin/realms/shared-instance" || c.KeycloakSyncClientID != "arcanum-sync" {
		t.Fatal("default sync client settings")
	}
}

// Each invalid case of section 4.5 fails with a message naming the entry.
func TestInvalid(t *testing.T) {
	cases := map[string]struct{ from, to, want string }{
		"unknown field":            {"database: {", "databse: {", "databse"},
		"no issuer":                {"issuer: https://auth.example.ch/realms/shared-instance", "issuer: http://auth.example.ch/realms/x", "issuer: must be an https URL"},
		"no sync secret":           {"keycloak_sync_client_secret_file: /run/secrets/kc", "keycloak_sync_client_id: x", "keycloak_sync_client_secret_file"},
		"delegated with URLs":      {"requires_delegation: true", `requires_delegation: true, return_urls: ["https://x.example.ch/r"]`, "requires_delegation has no return URLs"},
		"realms are gone":          {"issuer: https", "realms: []\nissuer: https", "realms"},
		"mutual TLS is gone":       {`callers_listen: ":8443"`, `callers_listen: ":8443", tls: {cert_file: c}`, "tls"},
		"http return URL":          {"https://app1.example.ch/connections/result", "http://app1.example.ch/r", "return URL"},
		"query in return URL":      {"https://app1.example.ch/connections/result", "https://app1.example.ch/r?x=1", "no query or fragment"},
		"fragment in return URL":   {"https://app1.example.ch/connections/result", "https://app1.example.ch/r#x", "no query or fragment"},
		"bad may_delegate_to":      {"may_delegate_to: [app1-ingest]", "may_delegate_to: [app1-backend]", "does not have requires_delegation"},
		"unknown oauth client":     {"oauth_client: google-app1", "oauth_client: google-app9", "integrations.drive-file"},
		"unknown integration":      {"integrations: [drive-file], user_token", "integrations: [drive-x], user_token", "callers.app1-backend: integration"},
		"missing active key":       {"active_master_key: 2", "active_master_key: 3", "keys.active_master_key"},
		"key file without version": {`"/run/secrets/mk{version}"`, `"/run/secrets/mk"`, "keys.master_key_file: must contain {version}"},
		"duplicate key version":    {"[1, 2]", "[1, 1, 2]", "duplicate version 1"},
		"old master_keys list":     {"master_key_versions: [1, 2]", "master_keys: [{version: 1, file: x}]", "master_keys"},
		"events_url is gone":       {"requires_delegation: true", "requires_delegation: true, events_url: https://x", "events_url"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			doc := strings.Replace(valid, tc.from, tc.to, 1)
			if doc == valid {
				t.Fatalf("replacement %q not found", tc.from)
			}
			_, err := Parse([]byte(doc))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestExpandEnv(t *testing.T) {
	env := map[string]string{"HOST_SUFFIX": "-test.example.ch", "EMPTY": ""}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }

	got, err := ExpandEnv([]byte("url: https://auth${HOST_SUFFIX}/r${EMPTY} $HOST_SUFFIX $$ ${1X}"), lookup)
	if err != nil {
		t.Fatal(err)
	}
	if want := "url: https://auth-test.example.ch/r $HOST_SUFFIX $$ ${1X}"; string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	_, err = ExpandEnv([]byte("a: ${B_MISSING} c: ${A_MISSING} d: ${A_MISSING}"), lookup)
	if err == nil || err.Error() != "environment variables not set: A_MISSING, B_MISSING" {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadExpands(t *testing.T) {
	t.Setenv("ARCANUM_TEST_HOST", "example.ch")
	doc := strings.ReplaceAll(valid, "example.ch", "${ARCANUM_TEST_HOST}")
	path := t.TempDir() + "/arcanum.yaml"
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.PublicURL != "https://arcanum.example.ch" {
		t.Fatalf("public_url = %q", c.Server.PublicURL)
	}
}

// OP4: the values of the design are the defaults, a caller may override its
// token limits, and a negative value is refused.
func TestRateLimitDefaults(t *testing.T) {
	c, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	rl := c.RateLimits
	if rl.RequestsPerSecond != 500 || rl.TokensPerSecond != 50 || rl.TokensBurst != 100 || rl.AuthorizePerMinute != 10 ||
		rl.RefreshBurst != 3 || rl.RefreshRefill != 5*time.Minute || rl.ProviderConcurrency != 32 {
		t.Fatalf("defaults: %+v", rl)
	}
	if r, b := c.TokenLimit(&c.Callers[0]); r != 50 || b != 100 {
		t.Fatalf("caller without override: %v %v", r, b)
	}
	over := strings.Replace(valid, "app1-backend, integrations: [drive-file],", "app1-backend, rate_limits: {tokens_per_second: 200, tokens_burst: 400}, integrations: [drive-file],", 1)
	c, err = Parse([]byte(over))
	if err != nil {
		t.Fatal(err)
	}
	if r, b := c.TokenLimit(&c.Callers[0]); r != 200 || b != 400 {
		t.Fatalf("override: %v %v", r, b)
	}
	if r, b := c.TokenLimit(&c.Callers[1]); r != 50 || b != 100 {
		t.Fatalf("another caller: %v %v", r, b)
	}
	set := strings.Replace(valid, "keys:", "rate_limits: {requests_per_second: 100, refresh_refill: 10m, provider_concurrency: 8}\nkeys:", 1)
	if c, err = Parse([]byte(set)); err != nil || c.RateLimits.RequestsPerSecond != 100 || c.RateLimits.RefreshRefill != 10*time.Minute || c.RateLimits.ProviderConcurrency != 8 || c.RateLimits.TokensBurst != 100 {
		t.Fatalf("set values: %+v %v", c, err)
	}
	for _, bad := range []string{"rate_limits: {tokens_burst: -1}\nkeys:", "rate_limits: {unknown: 1}\nkeys:"} {
		if _, err := Parse([]byte(strings.Replace(valid, "keys:", bad, 1))); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	neg := strings.Replace(valid, "app1-backend, integrations: [drive-file],", "app1-backend, rate_limits: {tokens_burst: -5}, integrations: [drive-file],", 1)
	if _, err := Parse([]byte(neg)); err == nil || !strings.Contains(err.Error(), "callers.app1-backend.rate_limits") {
		t.Fatalf("negative caller limit: %v", err)
	}
}
