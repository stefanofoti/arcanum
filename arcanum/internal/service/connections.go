package service

import (
	"context"
	"errors"
	"slices"

	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
	"github.com/stefanofoti/arcanum/arcanum/internal/store"
)

// Paging of GET /connections.
const (
	DefaultListLimit = 200
	MaxListLimit     = 1000
)

// ListRequest is the query of GET /connections (section 6.6).
type ListRequest struct {
	OwnerType   string
	OwnerID     string
	Integration string
	After       string
	Limit       int
}

// ListResponse is its answer. NextAfter is set when more connections follow:
// pass it as `after` to continue.
type ListResponse struct {
	Connections []*ConnectionView `json:"connections"`
	NextAfter   string            `json:"next_after,omitempty"`
}

// Connections lists the connections visible to the caller (R8), without tokens.
// The user JWT plays no part: a backend reconciling its state lists by owner
// or by integration.
func (s *Service) Connections(ctx context.Context, c *auth.Caller, req ListRequest) (*ListResponse, error) {
	if req.OwnerType != "" && req.OwnerType != "user" && req.OwnerType != "tenant" {
		return nil, Invalid("owner_type must be user or tenant")
	}
	if req.Limit < 0 || req.Limit > MaxListLimit {
		return nil, Invalid("limit must be between 1 and 1000")
	}
	limit := req.Limit
	if limit == 0 {
		limit = DefaultListLimit
	}
	clients := s.cfg.OAuthClientsOf(c.Def)
	if req.Integration != "" {
		if !c.Def.HasIntegration(req.Integration) {
			return nil, Err("caller_not_allowed")
		}
		in, _ := s.cfg.Integration(req.Integration)
		clients = []string{in.OAuthClient}
	}
	repo := s.st.Repo()
	conns, err := repo.ListConnections(ctx, store.ConnectionFilter{OAuthClients: clients, OwnerType: req.OwnerType,
		OwnerID: req.OwnerID, After: req.After, Limit: limit + 1})
	if err != nil {
		return nil, err
	}
	out := &ListResponse{Connections: []*ConnectionView{}}
	if len(conns) > limit {
		conns = conns[:limit]
		out.NextAfter = conns[limit-1].ID
	}
	ids := make([]string, len(conns))
	for i, cn := range conns {
		ids[i] = cn.ID
	}
	dels, err := repo.DelegationsOf(ctx, ids)
	if err != nil {
		return nil, err
	}
	for _, cn := range conns {
		v := s.viewWith(c, cn, dels[cn.ID])
		// With the integration given, only that integration's status.
		if req.Integration != "" {
			v.Integrations = slices.DeleteFunc(v.Integrations, func(i IntegrationStatus) bool { return i.ID != req.Integration })
		}
		out.Connections = append(out.Connections, v)
	}
	return out, nil
}

// IntegrationView is an integration the caller may use.
type IntegrationView struct {
	ID         string   `json:"id"`
	Provider   string   `json:"provider"`
	Scopes     []string `json:"scopes"`
	OwnerTypes []string `json:"owner_types"`
}

// Integrations is GET /integrations: what the caller may use.
func (s *Service) Integrations(c *auth.Caller) []IntegrationView {
	out := []IntegrationView{}
	for _, id := range c.Def.Integrations {
		in, ok := s.cfg.Integration(id)
		if !ok {
			continue
		}
		oc, _ := s.cfg.OAuthClient(in.OAuthClient)
		out = append(out, IntegrationView{ID: in.ID, Provider: oc.Provider, Scopes: in.Scopes, OwnerTypes: in.OwnerTypes})
	}
	return out
}

// DelegationRequestBody is the body of PUT /connections/{id}/delegations/{caller}.
type DelegationRequestBody struct {
	Integrations []string `json:"integrations"`
}

// visibleConnection returns a connection the caller sees (R8), or
// connection_not_found.
func (s *Service) visibleConnection(ctx context.Context, c *auth.Caller, id string) (*store.Connection, error) {
	conn, err := s.st.Repo().Connection(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, Err("connection_not_found")
	}
	if err != nil {
		return nil, err
	}
	if !slices.Contains(s.cfg.OAuthClientsOf(c.Def), conn.OAuthClient) {
		return nil, Err("connection_not_found")
	}
	return conn, nil
}

// ownerOnly applies the rule of the delegation endpoints: the owner's JWT is
// always required (section 6.2), and it must be the owner of the connection.
func (s *Service) ownerOnly(ctx context.Context, c *auth.Caller, u *auth.User, conn *store.Connection, action string) error {
	if u == nil {
		return Err("invalid_user_token")
	}
	if conn.OwnerType != "user" || conn.OwnerID != u.Sub {
		s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, ConnectionID: conn.ID, Action: action,
			Outcome: "denied", Reason: "owner_mismatch"})
		return Err("owner_mismatch")
	}
	return nil
}

// PutDelegation creates or replaces the delegation of a caller on a
// connection, with the owner present (section 6.6). The rules are those of
// `delegations` in authorize.
func (s *Service) PutDelegation(ctx context.Context, c *auth.Caller, u *auth.User, connID, target string, body DelegationRequestBody) (*DelegationView, error) {
	conn, err := s.visibleConnection(ctx, c, connID)
	if err != nil {
		return nil, err
	}
	if err := s.ownerOnly(ctx, c, u, conn, "delegation.put"); err != nil {
		return nil, err
	}
	if conn.Status == "suspended" {
		return nil, Err("owner_suspended")
	}
	req := []store.DelegationRequest{{Caller: target, Integrations: slices.Compact(slices.Sorted(slices.Values(body.Integrations)))}}
	if err := s.checkDelegations(c, conn.OAuthClient, req); err != nil {
		s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, ConnectionID: conn.ID, Action: "delegation.put",
			Outcome: "denied", Reason: "delegation_not_allowed"})
		return nil, err
	}
	if err := s.st.Repo().PutDelegation(ctx, conn.ID, target, req[0].Integrations, u.Sub); err != nil {
		return nil, err
	}
	s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, ConnectionID: conn.ID, Action: "delegation.put",
		Outcome: "success", Reason: target})
	return &DelegationView{Caller: target, Integrations: req[0].Integrations}, nil
}

// DeleteDelegation removes the delegation of a caller. It is idempotent: a
// delegation that is not there is already removed.
func (s *Service) DeleteDelegation(ctx context.Context, c *auth.Caller, u *auth.User, connID, target string) error {
	conn, err := s.visibleConnection(ctx, c, connID)
	if err != nil {
		return err
	}
	if err := s.ownerOnly(ctx, c, u, conn, "delegation.delete"); err != nil {
		return err
	}
	if _, err := s.st.Repo().DeleteDelegation(ctx, conn.ID, target); err != nil {
		return err
	}
	s.audit(ctx, store.Audit{Caller: c.Def.ID, UserID: u.Sub, ConnectionID: conn.ID, Action: "delegation.delete",
		Outcome: "success", Reason: target})
	return nil
}
