package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/stefanofoti/arcanum/arcanum/internal/config"
)

const issuer = "https://kc.test/realms/realm-a"

type fixture struct {
	t       *testing.T
	key     *rsa.PrivateKey
	other   *rsa.PrivateKey // a key the JWKS does not hold
	ver     *Verifier
	fetches int
	now     time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Now()}
	f.key, _ = rsa.GenerateKey(rand.Reader, 2048)
	f.other, _ = rsa.GenerateKey(rand.Reader, 2048)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.fetches++
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &f.key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	}))
	t.Cleanup(srv.Close)
	cfg := &config.Config{Issuer: issuer, JWKSURL: srv.URL, Callers: []config.Caller{
		{ID: "app1-backend", UserTokenAudiences: []string{"app1-api"}},
	}}
	f.ver = NewVerifier(cfg, nil)
	f.ver.now = func() time.Time { return f.now }
	return f
}

// token signs claims with key (kid k1) and algorithm alg.
func (f *fixture) token(key any, alg jose.SignatureAlgorithm, kid string, claims map[string]any) string {
	f.t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", kid)
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		f.t.Fatal(err)
	}
	raw, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		f.t.Fatal(err)
	}
	return raw
}

func (f *fixture) claims(over map[string]any) map[string]any {
	c := map[string]any{"iss": issuer, "aud": []string{"arcanum"}, "azp": "app1-backend", "sub": "service-account-app1-backend",
		"exp": f.now.Add(5 * time.Minute).Unix(), "iat": f.now.Unix()}
	for k, v := range over {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	return c
}

func (f *fixture) service(over map[string]any) string {
	return f.token(f.key, jose.RS256, "k1", f.claims(over))
}

func (f *fixture) user(over map[string]any) string {
	base := map[string]any{"aud": "app1-api", "azp": "app1-frontend", "sub": "user-anna"}
	for k, v := range over {
		base[k] = v
	}
	return f.token(f.key, jose.RS256, "k1", f.claims(base))
}

// Every way a service token fails is invalid_service_token (section 6.7).
func TestServiceTokenRefusals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if c, err := f.ver.ServiceToken(ctx, f.service(nil)); err != nil || c.Def.ID != "app1-backend" {
		t.Fatalf("valid token: %v", err)
	}
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	hs := f.token([]byte("0123456789abcdef0123456789abcdef"), jose.HS256, "k1", f.claims(nil))
	cases := map[string]string{
		"empty":                               "",
		"not a JWT":                           "abc.def",
		"expired":                             f.service(map[string]any{"exp": f.now.Add(-2 * time.Minute).Unix()}),
		"no exp":                              f.service(map[string]any{"exp": nil}),
		"issuer of another realm":             f.service(map[string]any{"iss": "https://kc.test/realms/realm-b"}),
		"no issuer":                           f.service(map[string]any{"iss": nil}),
		"audience is not arcanum":             f.service(map[string]any{"aud": []string{"account"}}),
		"no audience":                         f.service(map[string]any{"aud": nil}),
		"caller not configured":               f.service(map[string]any{"azp": "unknown-backend"}),
		"no azp":                              f.service(map[string]any{"azp": nil}),
		"signed by another key":               f.token(f.other, jose.RS256, "k1", f.claims(nil)),
		"unknown key id":                      f.token(f.key, jose.RS256, "k9", f.claims(nil)),
		"HMAC with a public key":              hs,
		"alg not allowed (ES256 key unknown)": f.token(ec, jose.ES256, "k1", f.claims(nil)),
		"alg none":                            "eyJhbGciOiJub25lIiwia2lkIjoiazEifQ." + b64(`{"iss":"`+issuer+`","aud":"arcanum","azp":"app1-backend","exp":9999999999}`) + ".",
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			c, err := f.ver.ServiceToken(ctx, raw)
			if c != nil || !errors.Is(err, ErrServiceToken) {
				t.Fatalf("got %v, %v; want ErrServiceToken", c, err)
			}
			if errors.Is(err, ErrUserToken) {
				t.Fatal("service token error must not read as user token error")
			}
		})
	}
}

func b64(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

// Every way a user JWT fails is invalid_user_token; an act claim is
// impersonation_not_allowed with the subject, for the audit (T12).
func TestUserTokenRefusals(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	caller, err := f.ver.ServiceToken(ctx, f.service(nil))
	if err != nil {
		t.Fatal(err)
	}
	if u, err := f.ver.UserToken(ctx, caller, f.user(nil)); err != nil || u.Sub != "user-anna" || u.Email != "" {
		t.Fatalf("valid user token: %v %v", u, err)
	}
	if u, err := f.ver.UserToken(ctx, caller, f.user(map[string]any{"email": "a@x.ch", "email_verified": true})); err != nil || u.Email != "a@x.ch" {
		t.Fatalf("verified e-mail: %v %v", u, err)
	}
	if u, _ := f.ver.UserToken(ctx, caller, f.user(map[string]any{"email": "a@x.ch"})); u.Email != "" {
		t.Fatal("an unverified e-mail was kept")
	}
	cases := map[string]string{
		"empty":                   "",
		"expired":                 f.user(map[string]any{"exp": f.now.Add(-2 * time.Minute).Unix()}),
		"issuer of another realm": f.user(map[string]any{"iss": "https://kc.test/realms/realm-b"}),
		"audience not allowed":    f.user(map[string]any{"aud": "app2-api"}),
		"no audience":             f.user(map[string]any{"aud": nil}),
		"no subject":              f.user(map[string]any{"sub": ""}),
		"signed by another key":   f.token(f.other, jose.RS256, "k1", f.claims(map[string]any{"aud": "app1-api"})),
		// A service token is not a user token: its audience is arcanum.
		"service token as user": f.service(nil),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			u, err := f.ver.UserToken(ctx, caller, raw)
			if u != nil || !errors.Is(err, ErrUserToken) {
				t.Fatalf("got %v, %v; want ErrUserToken", u, err)
			}
		})
	}
	for name, act := range map[string]any{"object": map[string]string{"sub": "operator"}, "empty object": map[string]string{}} {
		t.Run("act "+name, func(t *testing.T) {
			u, err := f.ver.UserToken(ctx, caller, f.user(map[string]any{"act": act}))
			if !errors.Is(err, ErrImpersonation) || u == nil || u.Sub != "user-anna" {
				t.Fatalf("got %v, %v; want ErrImpersonation with the subject", u, err)
			}
		})
	}
	// A null act claim is no act claim.
	if _, err := f.ver.UserToken(ctx, caller, f.user(map[string]any{"act": nil})); err != nil {
		t.Fatalf("absent act: %v", err)
	}
}

// The JWKS is fetched once for many tokens, and an unknown kid does not make
// the service refetch more often than every 10 seconds.
func TestJWKSCache(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if _, err := f.ver.ServiceToken(ctx, f.service(nil)); err != nil {
			t.Fatal(err)
		}
	}
	if f.fetches != 1 {
		t.Fatalf("%d fetches for 5 valid tokens", f.fetches)
	}
	bad := f.token(f.key, jose.RS256, "k9", f.claims(nil))
	for i := 0; i < 5; i++ {
		_, _ = f.ver.ServiceToken(ctx, bad)
	}
	if f.fetches != 1 {
		t.Fatalf("unknown kid refetched inside 10 s: %d fetches", f.fetches)
	}
	f.now = f.now.Add(11 * time.Second)
	_, _ = f.ver.ServiceToken(ctx, bad)
	if f.fetches != 2 {
		t.Fatalf("no refetch after 10 s: %d fetches", f.fetches)
	}
}

// A realm that cannot be reached refuses; it never lets a token through.
func TestJWKSUnavailable(t *testing.T) {
	f := newFixture(t)
	f.ver.cfg.JWKSURL = "http://127.0.0.1:1/certs"
	if _, err := f.ver.ServiceToken(context.Background(), f.service(nil)); !errors.Is(err, ErrServiceToken) {
		t.Fatalf("got %v", err)
	}
}

// Leeway: 30 seconds of clock skew are accepted, more are not.
func TestClockLeeway(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.ver.ServiceToken(ctx, f.service(map[string]any{"exp": f.now.Add(-20 * time.Second).Unix()})); err != nil {
		t.Fatalf("20 s past exp: %v", err)
	}
	if _, err := f.ver.ServiceToken(ctx, f.service(map[string]any{"exp": f.now.Add(-40 * time.Second).Unix()})); err == nil {
		t.Fatal("40 s past exp accepted")
	}
	if _, err := f.ver.ServiceToken(ctx, f.service(map[string]any{"nbf": f.now.Add(2 * time.Minute).Unix()})); err == nil {
		t.Fatal("token not yet valid accepted")
	}
}
