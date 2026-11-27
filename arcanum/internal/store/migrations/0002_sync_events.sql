-- WP 0.6: Keycloak user-state polling (section 4.3a) and event reading (section 6.8).

ALTER TABLE connections ADD COLUMN suspended_at timestamptz;

-- A single row: an Arcanum follows one realm (R25).
CREATE TABLE keycloak_sync (
    id                  integer     PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    last_disabled_check timestamptz,   -- last completed one-minute check
    last_full_check     timestamptz    -- last completed hourly check
);
INSERT INTO keycloak_sync DEFAULT VALUES;

-- Highest event id removed by the 7-day retention: a cursor below it answers
-- 410 cursor_expired.
CREATE TABLE events_retention (
    id             integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    purged_through bigint  NOT NULL DEFAULT 0
);
INSERT INTO events_retention DEFAULT VALUES;

