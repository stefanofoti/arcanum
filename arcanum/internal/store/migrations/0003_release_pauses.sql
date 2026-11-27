-- WP 2.10b: release pauses (section 4.8). Set and cleared only by the admin
-- commands `release pause` and `release resume`. An empty caller is the whole
-- instance; otherwise the id of one caller.
CREATE TABLE release_pauses (
    caller     text        PRIMARY KEY,
    actor      text        NOT NULL,
    reason     text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
