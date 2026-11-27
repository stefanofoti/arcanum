// Package keycloak reads user state from the Keycloak admin API with a
// service account that holds only view-users (design section 4.3a, R22).
package keycloak

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PageSize is the page size of the disabled-users listing.
const PageSize = 100

// ErrNotFound means the user does not exist (deleted).
var ErrNotFound = errors.New("keycloak: user not found")

// Client is the admin-API client of one realm.
type Client struct {
	TokenURL     string
	AdminURL     string // https://host/admin/realms/<realm>
	ClientID     string
	ClientSecret string
	HTTP         *http.Client

	mu      sync.Mutex
	token   string
	expires time.Time
}

// User is the part of a user representation Arcanum reads.
type User struct {
	ID      string `json:"id"`
	Enabled bool   `json:"enabled"`
}

// DisabledUsers lists every disabled user, page by page **[P]** (V13).
func (c *Client) DisabledUsers(ctx context.Context) ([]string, error) {
	var ids []string
	for first := 0; ; first += PageSize {
		q := url.Values{"enabled": {"false"}, "briefRepresentation": {"true"},
			"first": {strconv.Itoa(first)}, "max": {strconv.Itoa(PageSize)}}
		var page []User
		if err := c.get(ctx, "/users?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		for _, u := range page {
			if !u.Enabled { // guard against a server that ignores the filter
				ids = append(ids, u.ID)
			}
		}
		if len(page) < PageSize {
			return ids, nil
		}
	}
}

// GetUser reads one user. ErrNotFound means it was deleted.
func (c *Client) GetUser(ctx context.Context, id string) (*User, error) {
	var u User
	if err := c.get(ctx, "/users/"+url.PathEscape(id), &u); err != nil {
		return nil, err
	}
	return &u, nil
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	for attempt := 0; attempt < 2; attempt++ {
		tok, err := c.accessToken(ctx, attempt > 0)
		if err != nil {
			return err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.AdminURL+path, nil)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := c.HTTP.Do(req)
		if err != nil {
			return err
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		switch {
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			continue // token revoked or expired early: fetch a new one once
		case resp.StatusCode == http.StatusNotFound:
			return ErrNotFound
		case resp.StatusCode != http.StatusOK:
			return fmt.Errorf("keycloak: %s %s: status %d", http.MethodGet, strings.SplitN(path, "?", 2)[0], resp.StatusCode)
		}
		return json.Unmarshal(body, out)
	}
	return errors.New("keycloak: unauthorized")
}

func (c *Client) accessToken(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !force && c.token != "" && time.Now().Before(c.expires) {
		return c.token, nil
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {c.ClientID}, "client_secret": {c.ClientSecret}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var tr struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int    `json:"expires_in"`
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("keycloak: token endpoint status %d", resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tr); err != nil || tr.AccessToken == "" {
		return "", errors.New("keycloak: bad token response")
	}
	c.token = tr.AccessToken
	c.expires = time.Now().Add(time.Duration(tr.ExpiresIn)*time.Second - 30*time.Second)
	return c.token, nil
}
