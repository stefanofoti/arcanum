package service

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/stefanofoti/arcanum/arcanum/internal/auth"
)

// EventsResponse is the answer of GET /events (section 6.8).
type EventsResponse struct {
	Events     []map[string]any `json:"events"`
	NextCursor *string          `json:"next_cursor"`
	HasMore    bool             `json:"has_more"`
}

// FormatEventID renders an event id: increasing, fixed width.
func FormatEventID(id int64) string { return fmt.Sprintf("evt_%014X", id) }

// ParseEventID parses an id rendered by FormatEventID.
func ParseEventID(s string) (int64, bool) {
	h, ok := strings.CutPrefix(s, "evt_")
	if !ok || h == "" {
		return 0, false
	}
	n, err := strconv.ParseInt(h, 16, 64)
	return n, err == nil && n > 0
}

// Events returns the events after the cursor that the caller can see:
// connections on its OAuth clients (R8), committed more than
// EventSettle ago so no event is skipped.
func (s *Service) Events(ctx context.Context, c *auth.Caller, after string, limit int) (*EventsResponse, error) {
	var cursor int64
	if after != "" {
		var ok bool
		if cursor, ok = ParseEventID(after); !ok {
			return nil, Invalid("after is not an event id")
		}
	}
	if limit == 0 {
		limit = 100
	}
	if limit < 1 || limit > 100 {
		return nil, Invalid("limit must be between 1 and 100")
	}
	repo := s.st.Repo()
	if cursor > 0 {
		purged, err := repo.EventsPurgedThrough(ctx)
		if err != nil {
			return nil, err
		}
		if cursor < purged {
			return nil, Err("cursor_expired")
		}
	}
	evs, err := repo.EventsAfter(ctx, s.cfg.OAuthClientsOf(c.Def), cursor, limit+1, s.EventSettle)
	if err != nil {
		return nil, err
	}
	out := &EventsResponse{Events: []map[string]any{}}
	if len(evs) > limit {
		out.HasMore, evs = true, evs[:limit]
	}
	for _, e := range evs {
		var doc map[string]any
		if err := json.Unmarshal(e.Payload, &doc); err != nil {
			return nil, err
		}
		doc["id"] = FormatEventID(e.ID)
		out.Events = append(out.Events, doc)
	}
	switch {
	case len(evs) > 0:
		id := FormatEventID(evs[len(evs)-1].ID)
		out.NextCursor = &id
	case after != "":
		out.NextCursor = &after
	}
	return out, nil
}
