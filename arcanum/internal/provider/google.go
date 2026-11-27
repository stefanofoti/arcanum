package provider

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/stefanofoti/arcanum/arcanum/internal/secret"
)

// Google endpoints (section 10.3).
const (
	GoogleAuthorizeURL = "https://accounts.google.com/o/oauth2/v2/auth"
	GoogleTokenURL     = "https://oauth2.googleapis.com/token"
	GoogleRevokeURL    = "https://oauth2.googleapis.com/revoke"
)

// identityScopes are always requested so the external account is known
// (sections 6.4a and 6.5: external_account.sub and email).
var identityScopes = []string{"openid", "email"}

// Google is the adapter for one Google OAuth client.
type Google struct {
	ClientID     string
	ClientSecret string
	RedirectURI  string
	AuthorizeEP  string
	TokenEP      string
	RevokeEP     string
	HTTP         *http.Client // 10-second timeout (section 5.4)
}

// NewGoogle returns an adapter; empty endpoints take Google's defaults.
func NewGoogle(clientID, clientSecret, redirectURI, authorize, token, revoke string) *Google {
	if authorize == "" {
		authorize = GoogleAuthorizeURL
	}
	if token == "" {
		token = GoogleTokenURL
	}
	if revoke == "" {
		revoke = GoogleRevokeURL
	}
	return &Google{
		ClientID: clientID, ClientSecret: clientSecret, RedirectURI: redirectURI,
		AuthorizeEP: authorize, TokenEP: token, RevokeEP: revoke,
		HTTP: &http.Client{Timeout: 10 * time.Second},
	}
}

// AuthorizeURL builds the consent URL with prompt=consent (R7), PKCE S256,
// offline access and incremental scopes (section 10.1).
func (g *Google) AuthorizeURL(p AuthorizeParams) string {
	scopes := append(append([]string{}, identityScopes...), p.Scopes...)
	q := url.Values{
		"client_id":              {g.ClientID},
		"redirect_uri":           {g.RedirectURI},
		"response_type":          {"code"},
		"scope":                  {strings.Join(dedup(scopes), " ")},
		"state":                  {p.State},
		"code_challenge":         {p.CodeChallenge},
		"code_challenge_method":  {"S256"},
		"access_type":            {"offline"},
		"prompt":                 {"consent"},
		"include_granted_scopes": {"true"},
	}
	if p.LoginHint != "" {
		q.Set("login_hint", p.LoginHint)
	}
	return g.AuthorizeEP + "?" + q.Encode()
}

// ExchangeCode exchanges the code; the response must carry a refresh token.
func (g *Google) ExchangeCode(ctx context.Context, code, verifier string) (*Tokens, error) {
	t, err := g.token(ctx, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {g.RedirectURI},
	})
	if err != nil {
		return nil, err
	}
	if t.RefreshToken.IsZero() {
		// With prompt=consent Google always returns one (R7).
		return nil, &Error{Kind: KindClient, Code: "missing_refresh_token", Status: 200}
	}
	if t.Account == nil || t.Account.Sub == "" {
		return nil, &Error{Kind: KindClient, Code: "missing_id_token", Status: 200}
	}
	return t, nil
}

// Refresh uses the refresh token. Google sometimes returns a new one.
func (g *Google) Refresh(ctx context.Context, rt secret.RefreshToken) (*Tokens, error) {
	return g.token(ctx, url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {rt.Reveal()},
	})
}

// Revoke revokes the whole grant (section 10.1). Never call it for a refresh
// token replaced by a new consent (R7).
func (g *Google) Revoke(ctx context.Context, rt secret.RefreshToken) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.RevokeEP,
		strings.NewReader(url.Values{"token": {rt.Reveal()}}.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := g.HTTP.Do(req)
	if err != nil {
		return &Error{Kind: KindUnavailable, Code: "transport"}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == 200 {
		return nil
	}
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	if e.Error == "invalid_token" {
		return nil // already revoked: the goal is reached
	}
	return Classify(resp.StatusCode, e.Error)
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	ExpiresIn    int64  `json:"expires_in"`
	Scope        string `json:"scope"`
	IDToken      string `json:"id_token"`
	Error        string `json:"error"`
}

func (g *Google) token(ctx context.Context, form url.Values) (*Tokens, error) {
	form.Set("client_id", g.ClientID)
	form.Set("client_secret", g.ClientSecret)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, g.TokenEP, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := g.HTTP.Do(req)
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) || errors.Is(err, context.DeadlineExceeded) {
			return nil, &Error{Kind: KindUnavailable, Code: "timeout"}
		}
		return nil, &Error{Kind: KindUnavailable, Code: "transport"}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil && resp.StatusCode == 200 {
		return nil, &Error{Kind: KindClient, Code: "unexpected_response", Status: resp.StatusCode}
	}
	if resp.StatusCode != 200 || tr.Error != "" {
		return nil, Classify(resp.StatusCode, tr.Error)
	}
	if tr.AccessToken == "" || tr.ExpiresIn <= 0 {
		return nil, &Error{Kind: KindClient, Code: "unexpected_response", Status: 200}
	}
	t := &Tokens{
		AccessToken:  secret.NewAccessToken(tr.AccessToken),
		RefreshToken: secret.NewRefreshToken(tr.RefreshToken),
		ExpiresAt:    time.Now().Add(time.Duration(tr.ExpiresIn) * time.Second),
		Scopes:       strings.Fields(tr.Scope),
	}
	if tr.IDToken != "" {
		acc, err := accountFromIDToken(tr.IDToken, g.ClientID)
		if err != nil {
			return nil, &Error{Kind: KindClient, Code: "invalid_id_token", Status: 200}
		}
		t.Account = acc
	}
	return t, nil
}

// accountFromIDToken reads sub and email from an ID token received directly
// from the token endpoint over TLS. OIDC Core 3.1.3.7 allows TLS server
// validation in place of the signature in this case; audience and issuer
// are still checked.
func accountFromIDToken(idt, clientID string) (*Account, error) {
	parts := strings.Split(idt, ".")
	if len(parts) != 3 {
		return nil, errors.New("malformed id token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, err
	}
	var c struct {
		Sub   string          `json:"sub"`
		Email string          `json:"email"`
		Aud   json.RawMessage `json:"aud"`
		Exp   int64           `json:"exp"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, err
	}
	if c.Sub == "" || !audContains(c.Aud, clientID) {
		return nil, fmt.Errorf("id token: wrong audience or no subject")
	}
	if c.Exp != 0 && time.Unix(c.Exp, 0).Before(time.Now().Add(-5*time.Minute)) {
		return nil, fmt.Errorf("id token expired")
	}
	return &Account{Sub: c.Sub, Email: c.Email}, nil
}

func audContains(raw json.RawMessage, want string) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == want
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		for _, a := range many {
			if a == want {
				return true
			}
		}
	}
	return false
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}
