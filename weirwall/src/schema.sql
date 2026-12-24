CREATE TABLE IF NOT EXISTS subjects (
    sub TEXT PRIMARY KEY,
    identity_scope BLOB NOT NULL,
    credentials BLOB
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    sub TEXT REFERENCES subjects,
    login_hash BLOB UNIQUE,
    access_hash BLOB UNIQUE NOT NULL,
    access_exp INTEGER NOT NULL,
    refresh_hash BLOB UNIQUE NOT NULL,
    refresh_exp INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS scoped_tokens (
    hash BLOB PRIMARY KEY,
    session INTEGER NOT NULL REFERENCES sessions ON DELETE CASCADE,
    weir TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS scoped_session ON scoped_tokens(session);
CREATE VIEW IF NOT EXISTS session_access AS
    SELECT id,sub,access_exp,access_hash,NULL AS weir FROM sessions
    UNION ALL
    SELECT id,sub,access_exp,hash,weir FROM sessions JOIN scoped_tokens ON session=id;
CREATE TABLE IF NOT EXISTS static_scopes (
    hash BLOB PRIMARY KEY,
    static_hash BLOB NOT NULL,
    weir TEXT NOT NULL,
    expires INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS static_expiry ON static_scopes(expires);
CREATE TABLE IF NOT EXISTS spent (
    hash BLOB PRIMARY KEY,
    session INTEGER NOT NULL REFERENCES sessions ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS modules (
    id INTEGER PRIMARY KEY,
    sha256 BLOB NOT NULL,
    wasm BLOB NOT NULL,
    memory_size INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS weirs (
    id INTEGER PRIMARY KEY,
    token_hash BLOB NOT NULL UNIQUE,
    module INTEGER REFERENCES modules,
    configuration BLOB NOT NULL,
    expires_ms INTEGER,
    keepalive_ms INTEGER,
    keepalive_until_ms INTEGER,
    deadline_ms INTEGER GENERATED ALWAYS AS (
        CASE WHEN expires_ms IS NULL OR keepalive_until_ms < expires_ms
             THEN keepalive_until_ms ELSE expires_ms END
    )
);
CREATE INDEX IF NOT EXISTS weir_expiry ON weirs(deadline_ms);
-- Forks reuse the invoking instance through the caller's graph. The source
-- state ID pins the registration even if an upstream alias is reassigned.
CREATE TABLE IF NOT EXISTS forks (
    child INTEGER PRIMARY KEY REFERENCES weirs ON DELETE CASCADE,
    parent INTEGER REFERENCES weirs,
    scope BLOB,
    path BLOB NOT NULL,
    source INTEGER NOT NULL,
    CHECK ((parent IS NULL) != (scope IS NULL)),
    CHECK (parent < child)
);
CREATE TABLE IF NOT EXISTS weir_secrets (
    weir INTEGER PRIMARY KEY REFERENCES weirs ON DELETE CASCADE,
    sealed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS upstreams (
    child INTEGER NOT NULL REFERENCES weirs ON DELETE CASCADE,
    name TEXT NOT NULL,
    parent INTEGER REFERENCES weirs,
    subject TEXT REFERENCES subjects,
    static_hash BLOB,
    root_weir TEXT,
    PRIMARY KEY(child,name),
    CHECK ((parent IS NOT NULL) + (subject IS NOT NULL) + (static_hash IS NOT NULL) = 1),
    CHECK (parent < child)
);
-- Never reuse an ID while a cancelled session could still have a write in flight.
CREATE TABLE IF NOT EXISTS weir_state (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root TEXT UNIQUE,
    weir INTEGER UNIQUE REFERENCES weirs ON DELETE CASCADE,
    sealed BLOB,
    CHECK ((root IS NULL) != (weir IS NULL))
);
INSERT INTO weir_state(weir) SELECT id FROM weirs
    WHERE NOT EXISTS (SELECT 1 FROM weir_state WHERE weir=weirs.id);
-- Use the non-reusable weir_state ID. Revoking a grant must not let
-- its bearer erase the creator's logs.
CREATE TABLE IF NOT EXISTS log_readers (
    token_hash BLOB PRIMARY KEY,
    state_id INTEGER UNIQUE NOT NULL
);
CREATE TABLE IF NOT EXISTS weir_logs (
    state_id INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    compressed BLOB NOT NULL,
    PRIMARY KEY(state_id,sequence)
) WITHOUT ROWID;
-- Shared roots can serve many users. Attribute each batch independently.
CREATE TABLE IF NOT EXISTS subject_logs (
    sub TEXT NOT NULL REFERENCES subjects,
    position INTEGER NOT NULL,
    state_id INTEGER NOT NULL,
    sequence INTEGER NOT NULL,
    PRIMARY KEY(sub,position),
    FOREIGN KEY(state_id,sequence) REFERENCES weir_logs ON DELETE CASCADE
) WITHOUT ROWID;
