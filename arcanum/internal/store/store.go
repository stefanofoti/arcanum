// Package store is the only place where SQL is written (decision 34). A
// database belongs to one instance, so no table carries a realm (R25).
//
// Transactions are short and never span a provider call (R5); the database
// role limits each one to 2 seconds (section 6.8).
package store

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound is returned when a row does not exist.
var ErrNotFound = errors.New("store: not found")

//go:embed migrations/*.sql
var migrations embed.FS

// Store owns the connection pool.
type Store struct {
	pool *pgxpool.Pool
}

// Open connects to Postgres.
func Open(ctx context.Context, url, password string, maxConns int32) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	if password != "" {
		cfg.ConnConfig.Password = password
	}
	cfg.MaxConns = maxConns
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return &Store{pool: pool}, nil
}

// Close closes the pool.
func (s *Store) Close() { s.pool.Close() }

// Pool exposes the pool for health checks and pool statistics.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// Migrate applies the embedded migrations in order. Each runs in its own
// transaction.
func (s *Store) Migrate(ctx context.Context) error {
	if _, err := s.pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	names, err := fs.Glob(migrations, "migrations/*.sql")
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(strings.TrimPrefix(name, "migrations/"), ".sql")
		var exists bool
		if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)`, version).Scan(&exists); err != nil {
			return err
		}
		if exists {
			continue
		}
		sql, _ := migrations.ReadFile(name)
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, string(sql)); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, version)
			return err
		})
		if err != nil {
			return fmt.Errorf("migration %s: %w", version, err)
		}
	}
	return nil
}

// db is satisfied by the pool and by a transaction.
type db interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Repo runs queries on the pool or inside a transaction.
type Repo struct{ db db }

// Repo returns a repository outside any transaction.
func (s *Store) Repo() Repo { return Repo{s.pool} }

// InTx runs fn in one short transaction.
func (s *Store) InTx(ctx context.Context, fn func(Repo) error) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error { return fn(Repo{tx}) })
}

// --- oauth_states -----------------------------------------------------------

// Phases of an oauth_states row.
const (
	PhasePending            = "pending"
	PhaseAwaitingCompletion = "awaiting_completion"
	PhaseUsed               = "used"
)

// DelegationRequest is a delegation requested in authorize (R3).
type DelegationRequest struct {
	Caller       string   `json:"caller"`
	Integrations []string `json:"integrations"`
}

// State is a row of oauth_states.
type State struct {
	ID             string // SHA-256 of the state value
	Caller         string
	InitiatingUser string
	OwnerType      string
	OwnerID        string
	Integration    string
	OAuthClient    string
	Delegations    []DelegationRequest
	PKCEVerifier   string
	ReturnURL      string
	AuthorizeURL   string
	Reusable       bool
	Phase          string
	CompletionHash *string
	ProviderCode   []byte
	CodeDataKey    []byte
	CodeKeyVersion *int
	ConnectionID   *string
	ExpiresAt      time.Time
}

const stateCols = `id, caller, initiating_user, owner_type, owner_id, integration, oauth_client,
	requested_delegations, pkce_verifier, return_url, authorize_url, reusable, phase, completion_hash,
	provider_code, code_data_key, code_key_version, connection_id, expires_at`

func scanState(row pgx.Row) (*State, error) {
	var s State
	var dels []byte
	err := row.Scan(&s.ID, &s.Caller, &s.InitiatingUser, &s.OwnerType, &s.OwnerID, &s.Integration,
		&s.OAuthClient, &dels, &s.PKCEVerifier, &s.ReturnURL, &s.AuthorizeURL, &s.Reusable, &s.Phase,
		&s.CompletionHash, &s.ProviderCode, &s.CodeDataKey, &s.CodeKeyVersion, &s.ConnectionID, &s.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(dels, &s.Delegations); err != nil {
		return nil, err
	}
	return &s, nil
}

// CreateState inserts a pending state.
func (r Repo) CreateState(ctx context.Context, s *State) error {
	dels, err := json.Marshal(s.Delegations)
	if err != nil {
		return err
	}
	if s.Delegations == nil {
		dels = []byte("[]")
	}
	_, err = r.db.Exec(ctx, `INSERT INTO oauth_states (id, caller, initiating_user, owner_type, owner_id,
		integration, oauth_client, requested_delegations, pkce_verifier, return_url, authorize_url, reusable,
		phase, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'pending',$13)`,
		s.ID, s.Caller, s.InitiatingUser, s.OwnerType, s.OwnerID, s.Integration, s.OAuthClient,
		dels, s.PKCEVerifier, s.ReturnURL, s.AuthorizeURL, s.Reusable, s.ExpiresAt)
	return err
}

// FindReusableState returns a pending state created by POST /tokens for the
// same caller, user, integration and return URL, with at least minLeft left (R12).
func (r Repo) FindReusableState(ctx context.Context, caller, user, integration, returnURL string, minLeft time.Duration) (*State, error) {
	return scanState(r.db.QueryRow(ctx, `SELECT `+stateCols+` FROM oauth_states
		WHERE caller = $1 AND initiating_user = $2 AND integration = $3 AND return_url = $4
		  AND reusable AND phase = 'pending' AND expires_at > now() + $5::interval
		ORDER BY expires_at DESC LIMIT 1`,
		caller, user, integration, returnURL, fmt.Sprintf("%d seconds", int(minLeft.Seconds()))))
}

// CountPendingStates counts live pending states of a (caller, user) (R12).
func (r Repo) CountPendingStates(ctx context.Context, caller, user string) (int, error) {
	var n int
	err := r.db.QueryRow(ctx, `SELECT count(*) FROM oauth_states
		WHERE caller = $1 AND initiating_user = $2 AND phase = 'pending' AND expires_at > now()`,
		caller, user).Scan(&n)
	return n, err
}

// StateForCallback reads a state by its hash. The OAuth callback carries no
// credential: the state value is the proof (section 6.4).
func (r Repo) StateForCallback(ctx context.Context, id string) (*State, error) {
	return scanState(r.db.QueryRow(ctx, `SELECT `+stateCols+` FROM oauth_states WHERE id = $1`, id))
}

// AwaitCompletion moves a pending state to awaiting_completion with the
// encrypted provider code. It fails with ErrNotFound if the state is no
// longer pending.
func (r Repo) AwaitCompletion(ctx context.Context, id, completionHash string, code, dataKey []byte, keyVersion int, expires time.Time) error {
	tag, err := r.db.Exec(ctx, `UPDATE oauth_states SET phase = 'awaiting_completion', completion_hash = $2,
		provider_code = $3, code_data_key = $4, code_key_version = $5, expires_at = $6
		WHERE id = $1 AND phase = 'pending' AND expires_at > now()`,
		id, completionHash, code, dataKey, keyVersion, expires)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// MarkStateUsed closes a state and discards the provider code.
func (r Repo) MarkStateUsed(ctx context.Context, id string) error {
	_, err := r.db.Exec(ctx, `UPDATE oauth_states SET phase = 'used', provider_code = NULL, code_data_key = NULL, code_key_version = NULL
		WHERE id = $1`, id)
	return err
}

// StateByCompletion reads a state by its completion-code hash.
func (r Repo) StateByCompletion(ctx context.Context, completionHash string) (*State, error) {
	return scanState(r.db.QueryRow(ctx, `SELECT `+stateCols+` FROM oauth_states
		WHERE completion_hash = $1`, completionHash))
}

// ClaimCompletion atomically moves an awaiting_completion state to used and
// returns it with the encrypted provider code, so a completion code is
// exchanged at most once. The code columns are cleared in the same statement.
func (r Repo) ClaimCompletion(ctx context.Context, id string) (*State, error) {
	// Under READ COMMITTED a concurrent claim waits on the row lock, then
	// re-checks the phase and finds 'used': only one claim returns a row.
	return scanState(r.db.QueryRow(ctx, `WITH old AS (
		  SELECT `+stateCols+` FROM oauth_states
		  WHERE id = $1 AND phase = 'awaiting_completion' AND expires_at > now()
		  FOR UPDATE)
		UPDATE oauth_states o SET phase = 'used', provider_code = NULL, code_data_key = NULL, code_key_version = NULL
		FROM old WHERE o.id = old.id
		RETURNING old.id, old.caller, old.initiating_user, old.owner_type, old.owner_id, old.integration,
		  old.oauth_client, old.requested_delegations, old.pkce_verifier, old.return_url, old.authorize_url, old.reusable,
		  old.phase, old.completion_hash, old.provider_code, old.code_data_key, old.code_key_version,
		  old.connection_id, old.expires_at`, id))
}

// SetStateConnection records the connection a completion produced, for the
// idempotent repeat of POST /connections/complete (section 6.1).
func (r Repo) SetStateConnection(ctx context.Context, id, connID string) error {
	_, err := r.db.Exec(ctx, `UPDATE oauth_states SET connection_id = $2 WHERE id = $1`,
		id, connID)
	return err
}

// --- connections ------------------------------------------------------------

// Connection is a row of connections.
type Connection struct {
	ID              string
	OwnerType       string
	OwnerID         string
	OAuthClient     string
	ExternalSub     string
	ExternalEmail   string
	GrantedScopes   []string
	Status          string
	StatusBefore    *string
	DataKey         []byte
	KeyVersion      int
	RefreshToken    []byte
	AccessToken     []byte
	AccessExpiresAt *time.Time
	LeaseUntil      *time.Time
	LeaseID         *string
	LastRefreshAt   *time.Time
	LastError       *string
	CreatedAt       time.Time
}

const connCols = `id, owner_type, owner_id, oauth_client, external_sub, external_email, granted_scopes,
	status, status_before_suspension, data_key, master_key_version, refresh_token, access_token,
	access_token_expires_at, refresh_lease_until, refresh_lease_id, last_refresh_at, last_error, created_at`

func scanConn(row pgx.Row) (*Connection, error) {
	var c Connection
	err := row.Scan(&c.ID, &c.OwnerType, &c.OwnerID, &c.OAuthClient, &c.ExternalSub, &c.ExternalEmail,
		&c.GrantedScopes, &c.Status, &c.StatusBefore, &c.DataKey, &c.KeyVersion, &c.RefreshToken, &c.AccessToken,
		&c.AccessExpiresAt, &c.LeaseUntil, &c.LeaseID, &c.LastRefreshAt, &c.LastError, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// Connection reads a connection by id.
func (r Repo) Connection(ctx context.Context, id string) (*Connection, error) {
	return scanConn(r.db.QueryRow(ctx, `SELECT `+connCols+` FROM connections WHERE id = $1`,
		id))
}

// ConnectionByOwner reads the connection of an owner on an OAuth client.
func (r Repo) ConnectionByOwner(ctx context.Context, ownerType, ownerID, oauthClient string) (*Connection, error) {
	return scanConn(r.db.QueryRow(ctx, `SELECT `+connCols+` FROM connections
		WHERE owner_type = $1 AND owner_id = $2 AND oauth_client = $3`,
		ownerType, ownerID, oauthClient))
}

// InsertConnection creates a connection.
func (r Repo) InsertConnection(ctx context.Context, c *Connection) error {
	_, err := r.db.Exec(ctx, `INSERT INTO connections (id, owner_type, owner_id, oauth_client, external_sub,
		external_email, granted_scopes, status, data_key, master_key_version, refresh_token, access_token,
		access_token_expires_at, last_refresh_at) VALUES ($1,$2,$3,$4,$5,$6,$7,'active',$8,$9,$10,$11,$12,now())`,
		c.ID, c.OwnerType, c.OwnerID, c.OAuthClient, c.ExternalSub, c.ExternalEmail, c.GrantedScopes,
		c.DataKey, c.KeyVersion, c.RefreshToken, c.AccessToken, c.AccessExpiresAt)
	return err
}

// ReplaceConsent stores the tokens of a new consent on an existing
// connection and makes it active. The previous refresh token is discarded,
// never revoked (R7).
func (r Repo) ReplaceConsent(ctx context.Context, c *Connection) error {
	tag, err := r.db.Exec(ctx, `UPDATE connections SET external_email = $2, granted_scopes = $3, status = 'active',
		status_before_suspension = NULL, data_key = $4, master_key_version = $5, refresh_token = $6,
		access_token = $7, access_token_expires_at = $8, refresh_lease_until = NULL, refresh_lease_id = NULL,
		last_refresh_at = now(), last_error = NULL, updated_at = now()
		WHERE id = $1 AND status <> 'suspended'`,
		c.ID, c.ExternalEmail, c.GrantedScopes, c.DataKey, c.KeyVersion, c.RefreshToken,
		c.AccessToken, c.AccessExpiresAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// TakeLease takes the refresh lease of an active connection with one
// statement (section 5.4, step 3). It returns ErrNotFound when another
// request holds the lease or the connection is not active.
func (r Repo) TakeLease(ctx context.Context, id, leaseID string, d time.Duration) (*Connection, error) {
	return scanConn(r.db.QueryRow(ctx, `UPDATE connections
		SET refresh_lease_until = now() + $3::interval, refresh_lease_id = $2
		WHERE id = $1 AND status = 'active'
		  AND (refresh_lease_until IS NULL OR refresh_lease_until < now())
		RETURNING `+connCols, id, leaseID, fmt.Sprintf("%d milliseconds", d.Milliseconds())))
}

// RefreshResult is what a successful refresh writes.
type RefreshResult struct {
	AccessToken     []byte
	AccessExpiresAt time.Time
	GrantedScopes   []string // nil: unchanged
	// Set only when the provider issued a new refresh token: a new data key
	// and both fields re-encrypted with it.
	RefreshToken []byte
	DataKey      []byte
	KeyVersion   int
}

// StoreRefresh writes the result of a refresh and clears the lease, but only
// while the lease is still the one this request took (section 5.4, step 5).
// It reports whether the row was written.
func (r Repo) StoreRefresh(ctx context.Context, id, leaseID string, res RefreshResult) (bool, error) {
	var tag pgconn.CommandTag
	var err error
	if res.RefreshToken != nil {
		tag, err = r.db.Exec(ctx, `UPDATE connections SET access_token = $3, access_token_expires_at = $4,
			granted_scopes = COALESCE($5, granted_scopes), refresh_token = $6, data_key = $7, master_key_version = $8,
			refresh_lease_until = NULL, refresh_lease_id = NULL, last_refresh_at = now(), last_error = NULL, updated_at = now()
			WHERE id = $1 AND refresh_lease_id = $2`,
			id, leaseID, res.AccessToken, res.AccessExpiresAt, res.GrantedScopes,
			res.RefreshToken, res.DataKey, res.KeyVersion)
	} else {
		tag, err = r.db.Exec(ctx, `UPDATE connections SET access_token = $3, access_token_expires_at = $4,
			granted_scopes = COALESCE($5, granted_scopes),
			refresh_lease_until = NULL, refresh_lease_id = NULL, last_refresh_at = now(), last_error = NULL, updated_at = now()
			WHERE id = $1 AND refresh_lease_id = $2`,
			id, leaseID, res.AccessToken, res.AccessExpiresAt, res.GrantedScopes)
	}
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// MarkNeedsReauth moves the connection to needs_reauth and clears the lease
// (R11). It reports whether the row was changed under this lease.
func (r Repo) MarkNeedsReauth(ctx context.Context, id, leaseID, reason string) (bool, error) {
	tag, err := r.db.Exec(ctx, `UPDATE connections SET status = 'needs_reauth', last_error = $3,
		refresh_lease_until = NULL, refresh_lease_id = NULL, updated_at = now()
		WHERE id = $1 AND refresh_lease_id = $2 AND status = 'active'`,
		id, leaseID, reason)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// ReasonClientNotConfigured is the last error of a connection suspended
// because its OAuth client is not in the configuration.
const ReasonClientNotConfigured = "oauth_client_not_configured"

// SuspendLeased suspends an active connection under the lease this request
// holds, records the reason as its last error and clears the lease. It
// returns the connection as it is now, or nil if the lease is no longer
// this request's or the connection is no longer active.
func (r Repo) SuspendLeased(ctx context.Context, id, leaseID, reason string) (*Connection, error) {
	c, err := scanConn(r.db.QueryRow(ctx, `UPDATE connections SET status_before_suspension = status, status = 'suspended',
		suspended_at = now(), last_error = $3, refresh_lease_until = NULL, refresh_lease_id = NULL, updated_at = now()
		WHERE id = $1 AND refresh_lease_id = $2 AND status = 'active'
		RETURNING `+connCols, id, leaseID, reason))
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	return c, err
}

// ConnectionsPerClient counts the connections of each OAuth client id found
// in the table, whatever the configuration says.
func (r Repo) ConnectionsPerClient(ctx context.Context) (map[string]int, error) {
	rows, err := r.db.Query(ctx, `SELECT oauth_client, count(*) FROM connections GROUP BY oauth_client`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id string
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

// ReleaseLease clears the lease after a refresh that changed nothing.
func (r Repo) ReleaseLease(ctx context.Context, id, leaseID, lastError string) error {
	_, err := r.db.Exec(ctx, `UPDATE connections SET refresh_lease_until = NULL, refresh_lease_id = NULL,
		last_error = NULLIF($3, ''), updated_at = now()
		WHERE id = $1 AND refresh_lease_id = $2`, id, leaseID, lastError)
	return err
}

// --- delegations ------------------------------------------------------------

// Delegation is a row of delegations.
type Delegation struct {
	Caller       string
	Integrations []string
}

// PutDelegation creates or replaces a delegation.
func (r Repo) PutDelegation(ctx context.Context, connID, caller string, integrations []string, grantedBy string) error {
	_, err := r.db.Exec(ctx, `INSERT INTO delegations (connection_id, caller, integrations, granted_by)
		SELECT id, $2, $3, $4 FROM connections WHERE id = $1
		ON CONFLICT (connection_id, caller) DO UPDATE SET integrations = EXCLUDED.integrations,
		  granted_by = EXCLUDED.granted_by, granted_at = now()`,
		connID, caller, integrations, grantedBy)
	return err
}

// Delegations lists the delegations of a connection.
func (r Repo) Delegations(ctx context.Context, connID string) ([]Delegation, error) {
	rows, err := r.db.Query(ctx, `SELECT d.caller, d.integrations FROM delegations d
		JOIN connections c ON c.id = d.connection_id WHERE c.id = $1 ORDER BY d.caller`,
		connID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Delegation, error) {
		var d Delegation
		err := row.Scan(&d.Caller, &d.Integrations)
		return d, err
	})
}

// --- events and audit -------------------------------------------------------

// InsertEvent records an event in the transaction of the change (R21).
func (r Repo) InsertEvent(ctx context.Context, typ, connID, oauthClient string, payload any) error {
	p, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, err = r.db.Exec(ctx, `INSERT INTO events (type, connection_id, oauth_client, payload)
		VALUES ($1, $2, $3, $4)`, typ, connID, oauthClient, p)
	return err
}

// EventTypes returns the event types of a connection in order. Tests use it
// until GET /events exists (WP 0.6).
func (r Repo) EventTypes(ctx context.Context, connID string) ([]string, error) {
	rows, err := r.db.Query(ctx, `SELECT type FROM events WHERE connection_id = $1 ORDER BY id`,
		connID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Audit is one audit_log row.
type Audit struct {
	Caller       string
	UserID       string
	ConnectionID string
	Action       string
	Scopes       []string
	Outcome      string
	Reason       string
}

// InsertAudit appends to the audit log.
func (r Repo) InsertAudit(ctx context.Context, a Audit) error {
	_, err := r.db.Exec(ctx, `INSERT INTO audit_log (caller, user_id, connection_id, action, scopes, outcome, reason)
		VALUES ($1, NULLIF($2, ''), NULLIF($3, ''), $4, $5, $6, NULLIF($7, ''))`,
		a.Caller, a.UserID, a.ConnectionID, a.Action, a.Scopes, a.Outcome, a.Reason)
	return err
}

// AuditRows returns the audit rows in order (tests).
func (r Repo) AuditRows(ctx context.Context) ([]Audit, error) {
	rows, err := r.db.Query(ctx, `SELECT caller, COALESCE(user_id, ''), COALESCE(connection_id, ''), action,
		COALESCE(scopes, '{}'), outcome, COALESCE(reason, '') FROM audit_log ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Audit, error) {
		var a Audit
		err := row.Scan(&a.Caller, &a.UserID, &a.ConnectionID, &a.Action, &a.Scopes, &a.Outcome, &a.Reason)
		return a, err
	})
}

// --- WP 0.6: user state, revocation, events, retention ---------------------

// ConnectionsOfOwner lists the connections of a user owner.
func (r Repo) ConnectionsOfOwner(ctx context.Context, ownerID string) ([]*Connection, error) {
	rows, err := r.db.Query(ctx, `SELECT `+connCols+` FROM connections
		WHERE owner_type = 'user' AND owner_id = $1 ORDER BY id`, ownerID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Connection, error) { return scanConn(row) })
}

// OwnersAmong returns the user owners among ids that have at least one
// connection that is not suspended.
func (r Repo) OwnersAmong(ctx context.Context, ids []string) ([]string, error) {
	rows, err := r.db.Query(ctx, `SELECT DISTINCT owner_id FROM connections
		WHERE owner_type = 'user' AND status <> 'suspended' AND owner_id = ANY($1) ORDER BY 1`,
		ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SuspendedOwner is an owner with suspended connections.
type SuspendedOwner struct {
	OwnerID string
	Since   time.Time // earliest suspension
}

// SuspendedOwners lists owners with suspended connections.
func (r Repo) SuspendedOwners(ctx context.Context) ([]SuspendedOwner, error) {
	rows, err := r.db.Query(ctx, `SELECT owner_id, min(suspended_at) FROM connections
		WHERE owner_type = 'user' AND status = 'suspended' GROUP BY owner_id ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (SuspendedOwner, error) {
		var o SuspendedOwner
		err := row.Scan(&o.OwnerID, &o.Since)
		return o, err
	})
}

// AllOwners lists every user owner with at least one connection.
func (r Repo) AllOwners(ctx context.Context) ([]string, error) {
	rows, err := r.db.Query(ctx, `SELECT DISTINCT owner_id FROM connections
		WHERE owner_type = 'user' ORDER BY 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// SuspendOwner suspends the owner's connections that are not suspended yet,
// remembering the previous state, and returns them as they are now.
func (r Repo) SuspendOwner(ctx context.Context, ownerID string) ([]*Connection, error) {
	rows, err := r.db.Query(ctx, `UPDATE connections SET status_before_suspension = status, status = 'suspended',
		suspended_at = now(), refresh_lease_until = NULL, refresh_lease_id = NULL, updated_at = now()
		WHERE owner_type = 'user' AND owner_id = $1 AND status <> 'suspended'
		RETURNING `+connCols, ownerID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Connection, error) { return scanConn(row) })
}

// RestoreOwner moves the owner's suspended connections on the given OAuth
// clients back to the state held before suspension and returns them as they
// are now. A connection on a client that is not configured stays suspended:
// it has no adapter to work with (section 4.3). The last error that recorded
// such a suspension is cleared.
func (r Repo) RestoreOwner(ctx context.Context, ownerID string, oauthClients []string) ([]*Connection, error) {
	rows, err := r.db.Query(ctx, `UPDATE connections SET status = COALESCE(status_before_suspension, 'active'),
		status_before_suspension = NULL, suspended_at = NULL, updated_at = now(),
		last_error = CASE WHEN last_error = $3 THEN NULL ELSE last_error END
		WHERE owner_type = 'user' AND owner_id = $1 AND status = 'suspended' AND oauth_client = ANY($2)
		RETURNING `+connCols, ownerID, oauthClients, ReasonClientNotConfigured)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Connection, error) { return scanConn(row) })
}

// DeleteConnection removes a revoked connection with its encrypted data and
// delegations (section 4.3: revoked is final). It reports whether it existed.
func (r Repo) DeleteConnection(ctx context.Context, id string) (bool, error) {
	tag, err := r.db.Exec(ctx, `DELETE FROM connections WHERE id = $1`, id)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// SyncTimes returns the last completed checks (zero if never).
func (r Repo) SyncTimes(ctx context.Context) (disabled, full time.Time, err error) {
	var d, f *time.Time
	err = r.db.QueryRow(ctx, `SELECT last_disabled_check, last_full_check FROM keycloak_sync`).Scan(&d, &f)
	if errors.Is(err, pgx.ErrNoRows) {
		return time.Time{}, time.Time{}, nil
	}
	if d != nil {
		disabled = *d
	}
	if f != nil {
		full = *f
	}
	return disabled, full, err
}

// MarkSync records a completed check.
func (r Repo) MarkSync(ctx context.Context, full bool) error {
	col := "last_disabled_check"
	if full {
		col = "last_full_check"
	}
	// An upsert: without its single row the times would never be recorded,
	// and the per-owner check would run on every round.
	_, err := r.db.Exec(ctx, `INSERT INTO keycloak_sync (id, `+col+`) VALUES (1, now())
		ON CONFLICT (id) DO UPDATE SET `+col+` = excluded.`+col)
	return err
}

// Event is a row of events.
type Event struct {
	ID      int64
	Payload []byte
}

// EventsAfter returns the events with id > after, on the given
// OAuth clients (R8), committed more than settle ago (section 6.8).
func (r Repo) EventsAfter(ctx context.Context, oauthClients []string, after int64, limit int, settle time.Duration) ([]Event, error) {
	rows, err := r.db.Query(ctx, `SELECT id, payload FROM events
		WHERE oauth_client = ANY($1) AND id > $2
		  AND created_at < clock_timestamp() - $4::interval
		ORDER BY id LIMIT $3`,
		oauthClients, after, limit, fmt.Sprintf("%d milliseconds", settle.Milliseconds()))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Event, error) {
		var e Event
		err := row.Scan(&e.ID, &e.Payload)
		return e, err
	})
}

// EventsPurgedThrough returns the highest event id removed by retention.
func (r Repo) EventsPurgedThrough(ctx context.Context) (int64, error) {
	var n int64
	err := r.db.QueryRow(ctx, `SELECT purged_through FROM events_retention`).Scan(&n)
	return n, err
}

// PurgeExpired applies the retention rules: events after eventsMaxAge (7 days),
// oauth_states one day after expiry (R15), audit rows after auditMaxAge (R15).
func (s *Store) PurgeExpired(ctx context.Context, eventsMaxAge, auditMaxAge time.Duration) error {
	return s.InTx(ctx, func(r Repo) error {
		if _, err := r.db.Exec(ctx, `WITH gone AS (
			  DELETE FROM events WHERE created_at < now() - $1::interval RETURNING id)
			UPDATE events_retention SET purged_through = GREATEST(purged_through, (SELECT COALESCE(max(id), 0) FROM gone))`,
			fmt.Sprintf("%d seconds", int64(eventsMaxAge.Seconds()))); err != nil {
			return err
		}
		if _, err := r.db.Exec(ctx, `DELETE FROM oauth_states WHERE expires_at < now() - interval '1 day'`); err != nil {
			return err
		}
		_, err := r.db.Exec(ctx, `DELETE FROM audit_log WHERE created_at < now() - $1::interval`,
			fmt.Sprintf("%d seconds", int64(auditMaxAge.Seconds())))
		return err
	})
}

// --- master-key rotation (section 4.7) --------------------------------------

// RewrapFunc returns the data key moved to the active master key.
type RewrapFunc func(id string, version int, wrapped []byte) (newWrapped []byte, newVersion int, err error)

// RowsPerKeyVersion counts the rows that hold a wrapped data key, per
// master-key version: connections, and oauth_states that hold a provider code.
func (r Repo) RowsPerKeyVersion(ctx context.Context) (map[int]int, error) {
	rows, err := r.db.Query(ctx, `SELECT v, count(*) FROM (
			SELECT master_key_version AS v FROM connections
			UNION ALL SELECT code_key_version FROM oauth_states WHERE code_data_key IS NOT NULL) t
		GROUP BY v`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int]int{}
	for rows.Next() {
		var v, n int
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		out[v] = n
	}
	return out, rows.Err()
}

// Rewrap moves up to limit data keys that are not on the active version, in
// one transaction. Rows locked by another transaction (a refresh in progress)
// are skipped and found again in the next round. A row that fn cannot
// re-wrap (for example a version that is not loaded) is left as it is and
// counted in failed. It returns the number of rows moved.
func (s *Store) Rewrap(ctx context.Context, active, limit int, fn RewrapFunc) (moved, failed int, err error) {
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		for _, t := range []struct{ table, key, ver, where string }{
			{"connections", "data_key", "master_key_version", ""},
			{"oauth_states", "code_data_key", "code_key_version", "AND code_data_key IS NOT NULL"},
		} {
			rows, err := tx.Query(ctx, fmt.Sprintf(`SELECT id, %[2]s, %[3]s FROM %[1]s
				WHERE %[3]s <> $1 %[4]s ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED`, t.table, t.key, t.ver, t.where), active, limit-moved-failed)
			if err != nil {
				return err
			}
			type item struct {
				id      string
				key     []byte
				version int
			}
			var items []item
			for rows.Next() {
				var it item
				if err := rows.Scan(&it.id, &it.key, &it.version); err != nil {
					rows.Close()
					return err
				}
				items = append(items, it)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return err
			}
			for _, it := range items {
				nk, nv, ferr := fn(it.id, it.version, it.key)
				if ferr != nil {
					failed++
					continue
				}
				if _, err := tx.Exec(ctx, fmt.Sprintf(`UPDATE %s SET %s = $2, %s = $3 WHERE id = $1`, t.table, t.key, t.ver), it.id, nk, nv); err != nil {
					return err
				}
				moved++
			}
			if moved+failed >= limit {
				break
			}
		}
		return nil
	})
	return moved, failed, err
}

// --- listing and delegations (section 6.6) -----------------------------------

// ConnectionFilter selects connections for GET /connections.
type ConnectionFilter struct {
	OAuthClients []string // visibility (R8): only these clients
	OwnerType    string   // "" for any
	OwnerID      string   // "" for any
	After        string   // connection id: return only ids greater than this
	Limit        int
}

// ListConnections returns up to Limit connections in id order. The service
// asks for one more than it shows, to know whether more follow.
func (r Repo) ListConnections(ctx context.Context, f ConnectionFilter) ([]*Connection, error) {
	rows, err := r.db.Query(ctx, `SELECT `+connCols+` FROM connections
		WHERE oauth_client = ANY($1)
		  AND ($2 = '' OR owner_type = $2) AND ($3 = '' OR owner_id = $3)
		  AND ($4 = '' OR id > $4)
		ORDER BY id LIMIT $5`, f.OAuthClients, f.OwnerType, f.OwnerID, f.After, f.Limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Connection, error) { return scanConn(row) })
}

// DelegationsOf returns the delegations of several connections, by connection id.
func (r Repo) DelegationsOf(ctx context.Context, ids []string) (map[string][]Delegation, error) {
	rows, err := r.db.Query(ctx, `SELECT connection_id, caller, integrations FROM delegations
		WHERE connection_id = ANY($1) ORDER BY connection_id, caller`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]Delegation{}
	for rows.Next() {
		var id string
		var d Delegation
		if err := rows.Scan(&id, &d.Caller, &d.Integrations); err != nil {
			return nil, err
		}
		out[id] = append(out[id], d)
	}
	return out, rows.Err()
}

// DeleteDelegation removes a delegation. It reports whether it existed.
func (r Repo) DeleteDelegation(ctx context.Context, connID, caller string) (bool, error) {
	tag, err := r.db.Exec(ctx, `DELETE FROM delegations WHERE connection_id = $1 AND caller = $2`, connID, caller)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// --- keep-alive (section 5.4) ------------------------------------------------

// KeepAliveDue returns the ids of active connections whose last refresh (or,
// when there has been none, creation) is older than after, oldest first, that
// no request is refreshing now. Suspended and needs_reauth connections are
// skipped: the first must not use its token, the second cannot refresh.
func (r Repo) KeepAliveDue(ctx context.Context, after time.Duration, limit int) ([]string, error) {
	rows, err := r.db.Query(ctx, `SELECT id FROM connections
		WHERE status = 'active'
		  AND COALESCE(last_refresh_at, created_at) < now() - $1::interval
		  AND (refresh_lease_until IS NULL OR refresh_lease_until < now())
		ORDER BY COALESCE(last_refresh_at, created_at), id LIMIT $2`,
		fmt.Sprintf("%d seconds", int64(after.Seconds())), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// --- release pauses (section 4.8) -------------------------------------------

// Pause is a row of release_pauses. Caller is empty for the whole instance.
type Pause struct {
	Caller    string
	Actor     string
	Reason    string
	CreatedAt time.Time
}

// Pauses lists the active release pauses.
func (r Repo) Pauses(ctx context.Context) ([]Pause, error) {
	rows, err := r.db.Query(ctx, `SELECT caller, actor, reason, created_at FROM release_pauses ORDER BY caller`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Pause, error) {
		var p Pause
		err := row.Scan(&p.Caller, &p.Actor, &p.Reason, &p.CreatedAt)
		return p, err
	})
}

// SetPause records a pause. It reports false when one was there already; the
// first actor and reason stay.
func (r Repo) SetPause(ctx context.Context, caller, actor, reason string) (bool, error) {
	tag, err := r.db.Exec(ctx, `INSERT INTO release_pauses (caller, actor, reason) VALUES ($1, $2, $3)
		ON CONFLICT (caller) DO NOTHING`, caller, actor, reason)
	return tag.RowsAffected() == 1, err
}

// ClearPause removes a pause. It reports whether there was one.
func (r Repo) ClearPause(ctx context.Context, caller string) (bool, error) {
	tag, err := r.db.Exec(ctx, `DELETE FROM release_pauses WHERE caller = $1`, caller)
	return tag.RowsAffected() == 1, err
}
