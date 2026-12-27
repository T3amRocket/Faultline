-- People, their work, and a searchable copy of the events.
-- The evidence itself stays in the files under data/evidence.
-- STRICT makes SQLite refuse values of the wrong type.

CREATE TABLE users (
    id          INTEGER PRIMARY KEY,
    username    TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name        TEXT NOT NULL,
    roles       TEXT NOT NULL,               -- JSON list
    password    TEXT NOT NULL,               -- Argon2id hash with its own salt and settings
    must_change INTEGER NOT NULL DEFAULT 0,
    totp_secret TEXT,                        -- encrypted with data/keys/totp.key
    totp_on     INTEGER NOT NULL DEFAULT 0,
    totp_step   INTEGER NOT NULL DEFAULT 0,  -- newest code used, so no code works twice
    active      INTEGER NOT NULL DEFAULT 1,
    created_ms  INTEGER NOT NULL
) STRICT;

CREATE TABLE sessions (
    token_hash  TEXT PRIMARY KEY,            -- the cookie itself is never stored
    user_id     INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    csrf        TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    seen_ms     INTEGER NOT NULL
) STRICT;

CREATE TABLE login_failures (
    username    TEXT PRIMARY KEY,
    count       INTEGER NOT NULL,
    last_ms     INTEGER NOT NULL
) STRICT;

CREATE TABLE chains (                        -- how far each evidence chain was read
    stream      TEXT PRIMARY KEY,
    seq         INTEGER NOT NULL,
    hash        TEXT NOT NULL,
    broken_at   INTEGER,
    problem     TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE incidents (
    id          INTEGER PRIMARY KEY,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    rank        INTEGER NOT NULL,            -- how well the title event explains the incident
    asset       TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'acknowledged', 'closed')),
    escalated   INTEGER NOT NULL DEFAULT 0,
    verdict     TEXT NOT NULL DEFAULT '' CHECK (verdict IN ('', 'real', 'false', 'test')),
    root_cause  TEXT NOT NULL DEFAULT '',
    assignee    INTEGER REFERENCES users ON DELETE SET NULL,
    opened_ms   INTEGER NOT NULL,
    active_ms   INTEGER NOT NULL,            -- newest alert, used for grouping
    last_ms     INTEGER NOT NULL,            -- newest entry of any kind
    closed_ms   INTEGER,
    entries     INTEGER NOT NULL DEFAULT 0,
    last_text   TEXT NOT NULL DEFAULT ''
) STRICT;
CREATE INDEX incidents_by_time ON incidents (last_ms);

CREATE TABLE events (
    stream      TEXT NOT NULL,
    seq         INTEGER NOT NULL,
    time_ms     INTEGER NOT NULL,
    type        TEXT NOT NULL,
    severity    TEXT NOT NULL,
    action      TEXT NOT NULL,
    rule        TEXT NOT NULL DEFAULT '',
    technique   TEXT NOT NULL DEFAULT '',
    user        TEXT NOT NULL DEFAULT '',
    title       TEXT NOT NULL,
    incident_id INTEGER REFERENCES incidents,
    body        TEXT NOT NULL,               -- the full record, exactly as in the evidence file
    PRIMARY KEY (stream, seq)
) STRICT, WITHOUT ROWID;
CREATE INDEX events_by_incident ON events (incident_id, time_ms);
CREATE INDEX events_by_time ON events (time_ms);

CREATE TABLE reads (                         -- for the unread counters
    user_id     INTEGER NOT NULL REFERENCES users ON DELETE CASCADE,
    incident_id INTEGER NOT NULL REFERENCES incidents ON DELETE CASCADE,
    seen        INTEGER NOT NULL,
    PRIMARY KEY (user_id, incident_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE samples (                       -- twice a second, only for charts
    time_ms     INTEGER PRIMARY KEY,
    level       REAL, pressure REAL, steam_flow REAL, feed_flow REAL, estimate REAL,
    state       TEXT NOT NULL
) STRICT;

CREATE TABLE policies (
    number      INTEGER PRIMARY KEY,
    text        TEXT NOT NULL,
    sha256      TEXT NOT NULL,
    status      TEXT NOT NULL CHECK (status IN ('proposed', 'active', 'replaced', 'rejected')),
    comment     TEXT NOT NULL,
    proposed_by INTEGER REFERENCES users,
    proposed_ms INTEGER NOT NULL,
    decided_by  INTEGER REFERENCES users,
    decided_ms  INTEGER,
    CHECK (decided_by IS NULL OR decided_by <> proposed_by)  -- two people, even if the code has a bug
) STRICT;
CREATE UNIQUE INDEX one_active_policy ON policies (status) WHERE status = 'active';

CREATE TABLE overrides (
    id           INTEGER PRIMARY KEY,
    incident_id  INTEGER NOT NULL REFERENCES incidents,
    device       TEXT NOT NULL,
    writes       TEXT NOT NULL,              -- JSON: register address to value
    what         TEXT NOT NULL,              -- the same for people
    reason       TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('asked', 'approved', 'rejected', 'used')),
    requested_by INTEGER NOT NULL REFERENCES users,
    requested_ms INTEGER NOT NULL,
    decided_by   INTEGER REFERENCES users,
    decided_ms   INTEGER,
    expires_ms   INTEGER,
    CHECK (decided_by IS NULL OR decided_by <> requested_by)
) STRICT;

CREATE TABLE assets (                        -- what people wrote about a device
    address     TEXT PRIMARY KEY,
    label       TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT ''
) STRICT;

CREATE TABLE runs (                          -- attack range runs, to measure detection time
    id          INTEGER PRIMARY KEY,
    attack      TEXT NOT NULL,
    mode        TEXT NOT NULL,
    user_id     INTEGER REFERENCES users,
    started_ms  INTEGER NOT NULL,
    stopped_ms  INTEGER
) STRICT;

CREATE TABLE settings (
    name        TEXT PRIMARY KEY,
    value       TEXT NOT NULL                -- secrets are encrypted
) STRICT;
