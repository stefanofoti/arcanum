-- Arcanum schema, design section 4.6. A database belongs to one instance:
-- no table carries a realm (R25).

CREATE TABLE connections (
    id                       text        PRIMARY KEY,           -- immutable, never reused
    owner_type               text        NOT NULL CHECK (owner_type IN ('user', 'tenant')),
    owner_id                 text        NOT NULL,
    oauth_client             text        NOT NULL,
    external_sub             text        NOT NULL,
    external_email           text        NOT NULL DEFAULT '',
    granted_scopes           text[]      NOT NULL,
    status                   text        NOT NULL CHECK (status IN ('active', 'needs_reauth', 'suspended')),
    status_before_suspension text,
    data_key                 bytea       NOT NULL,              -- wrapped by the master key
    master_key_version       integer     NOT NULL,
    refresh_token            bytea       NOT NULL,              -- encrypted, field refresh_token
    access_token             bytea,                             -- encrypted, field access_token
    access_token_expires_at  timestamptz,
    refresh_lease_until      timestamptz,                       -- R5
    refresh_lease_id         text,
    last_refresh_at          timestamptz,
    last_error               text,
    created_at               timestamptz NOT NULL DEFAULT now(),
    updated_at               timestamptz NOT NULL DEFAULT now(),
    UNIQUE (owner_type, owner_id, oauth_client)
);

CREATE TABLE delegations (
    connection_id text        NOT NULL REFERENCES connections (id) ON DELETE CASCADE,
    caller        text        NOT NULL,
    integrations  text[]      NOT NULL,
    granted_by    text        NOT NULL,
    granted_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (connection_id, caller)
);

CREATE TABLE oauth_states (
    id                    text        PRIMARY KEY,               -- SHA-256 of the state value, hex
    caller                text        NOT NULL,
    initiating_user       text        NOT NULL,
    owner_type            text        NOT NULL,
    owner_id              text        NOT NULL,
    integration           text        NOT NULL,
    oauth_client          text        NOT NULL,
    requested_delegations jsonb       NOT NULL DEFAULT '[]',
    pkce_verifier         text        NOT NULL,
    return_url            text        NOT NULL,
    authorize_url         text        NOT NULL,                  -- reused for R12; holds no secret
    reusable              boolean     NOT NULL DEFAULT false,    -- created by POST /tokens (R12)
    phase                 text        NOT NULL CHECK (phase IN ('pending', 'awaiting_completion', 'used')),
    completion_hash       text        UNIQUE,                    -- SHA-256 of the completion code, hex
    provider_code         bytea,                                 -- encrypted, field provider_code
    code_data_key         bytea,
    code_key_version      integer,
    connection_id         text,
    expires_at            timestamptz NOT NULL,
    created_at            timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX oauth_states_pending ON oauth_states (caller, initiating_user, phase, expires_at);

-- Pulled by callers with GET /events (section 6.8, R21). Written in the
-- transaction of the change it records.
CREATE TABLE events (
    id            bigserial   PRIMARY KEY,
    type          text        NOT NULL,
    connection_id text        NOT NULL,
    oauth_client  text        NOT NULL,
    payload       jsonb       NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT clock_timestamp()
);

CREATE TABLE audit_log (
    id            bigserial   PRIMARY KEY,
    caller        text        NOT NULL,
    user_id       text,
    connection_id text,
    action        text        NOT NULL,
    scopes        text[],
    outcome       text        NOT NULL,
    reason        text,
    created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_log_time ON audit_log (created_at);
