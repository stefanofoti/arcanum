// Package auth authenticates calls to the caller API (design section 6.2):
// the service token names the caller and the optional user JWT names the
// user. Both must come from the one issuer this Arcanum trusts, the realm of
// its instance (R25).
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/stefanofoti/arcanum/arcanum/internal/config"
)

// ServiceAudience is the audience every service token must carry.
const ServiceAudience = "arcanum"

// Errors map to invalid_service_token, invalid_user_token and
// impersonation_not_allowed (section 6.7). Details go to the log, never to
// the caller.
var (
	ErrServiceToken  = errors.New("invalid service token")
	ErrUserToken     = errors.New("invalid user token")
	ErrImpersonation = errors.New("impersonation not allowed")
)

var allowedAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.PS256, jose.ES256}

// Caller is an authenticated caller: a caller defined in the configuration.
type Caller struct {
	Def *config.Caller
}

// User is the subject of a verified user JWT.
type User struct {
	Sub string
	// Email is the verified e-mail of the user token, used only as the
	// login_hint of a first connection; never as an identity (section 7.2).
	Email string
}

// Claims holds the claims Arcanum reads.
type Claims struct {
	jwt.Claims
	AZP           string          `json:"azp"`
	Act           json.RawMessage `json:"act"`
	Email         string          `json:"email"`
	EmailVerified bool            `json:"email_verified"`
}

// Verifier verifies JWTs against the JWKS of the instance's realm.
type Verifier struct {
	cfg  *config.Config
	http *http.Client
	now  func() time.Time

	mu   sync.Mutex
	keys *keySet
}

type keySet struct {
	keys      jose.JSONWebKeySet
	fetchedAt time.Time
}

// NewVerifier returns a verifier. httpClient may be nil.
func NewVerifier(cfg *config.Config, httpClient *http.Client) *Verifier {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 5 * time.Second}
	}
	return &Verifier{cfg: cfg, http: httpClient, now: time.Now}
}

// ServiceToken verifies a service token: signature, issuer equal to the
// instance's realm, audience arcanum, azp a configured caller.
func (v *Verifier) ServiceToken(ctx context.Context, raw string) (*Caller, error) {
	cl, err := v.verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrServiceToken, err)
	}
	if !slices.Contains([]string(cl.Audience), ServiceAudience) {
		return nil, fmt.Errorf("%w: audience %v", ErrServiceToken, cl.Audience)
	}
	def, ok := v.cfg.Caller(cl.AZP)
	if !ok {
		return nil, fmt.Errorf("%w: caller %q not defined", ErrServiceToken, cl.AZP)
	}
	return &Caller{Def: def}, nil
}

// UserToken verifies a user JWT for the caller: same issuer, audience among
// the caller's user_token_audiences, no act claim.
func (v *Verifier) UserToken(ctx context.Context, c *Caller, raw string) (*User, error) {
	cl, err := v.verify(ctx, raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUserToken, err)
	}
	if len(cl.Act) > 0 && string(cl.Act) != "null" {
		// The subject is returned with the error so the refusal can be audited (T12).
		return &User{Sub: cl.Subject}, ErrImpersonation
	}
	if !c.Def.AcceptsAudience(cl.Audience) {
		return nil, fmt.Errorf("%w: audience %v not accepted for %s", ErrUserToken, cl.Audience, c.Def.ID)
	}
	if cl.Subject == "" {
		return nil, fmt.Errorf("%w: no subject", ErrUserToken)
	}
	u := &User{Sub: cl.Subject}
	if cl.EmailVerified {
		u.Email = cl.Email
	}
	return u, nil
}

func (v *Verifier) verify(ctx context.Context, raw string) (*Claims, error) {
	tok, err := jwt.ParseSigned(raw, allowedAlgs)
	if err != nil {
		return nil, err
	}
	if len(tok.Headers) != 1 {
		return nil, errors.New("exactly one signature expected")
	}
	key, err := v.key(ctx, tok.Headers[0].KeyID)
	if err != nil {
		return nil, err
	}
	var cl Claims
	if err := tok.Claims(key, &cl); err != nil {
		return nil, err
	}
	if cl.Expiry == nil {
		return nil, errors.New("no exp")
	}
	if err := cl.Claims.ValidateWithLeeway(jwt.Expected{Issuer: v.cfg.Issuer, Time: v.now()}, 30*time.Second); err != nil {
		return nil, err
	}
	return &cl, nil
}

// key returns the verification key for kid, refreshing the JWKS on an
// unknown kid at most once every 10 seconds.
func (v *Verifier) key(ctx context.Context, kid string) (any, error) {
	v.mu.Lock()
	ks := v.keys
	v.mu.Unlock()
	if ks != nil {
		if k := ks.keys.Key(kid); len(k) == 1 {
			return k[0].Key, nil
		}
		if v.now().Sub(ks.fetchedAt) < 10*time.Second {
			return nil, fmt.Errorf("unknown key id %q", kid)
		}
	}
	set, err := v.fetch(ctx, v.cfg.JWKSURL)
	if err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	v.mu.Lock()
	v.keys = &keySet{keys: *set, fetchedAt: v.now()}
	v.mu.Unlock()
	if k := set.Key(kid); len(k) == 1 {
		return k[0].Key, nil
	}
	return nil, fmt.Errorf("unknown key id %q", kid)
}

func (v *Verifier) fetch(ctx context.Context, url string) (*jose.JSONWebKeySet, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, err
	}
	// Keep signing keys only.
	keys := set.Keys[:0]
	for _, k := range set.Keys {
		if k.Use == "" || k.Use == "sig" {
			keys = append(keys, k)
		}
	}
	set.Keys = keys
	return &set, nil
}
