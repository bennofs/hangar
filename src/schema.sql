PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS provider (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    token_url TEXT NOT NULL,
    introspection_url TEXT NOT NULL,
    client_id TEXT NOT NULL,
    audience TEXT
);
CREATE TABLE IF NOT EXISTS subjects (
    sub TEXT PRIMARY KEY,
    credentials BLOB
);
CREATE TABLE IF NOT EXISTS sessions (
    id INTEGER PRIMARY KEY,
    sub TEXT NOT NULL REFERENCES subjects,
    access_hash BLOB UNIQUE NOT NULL,
    access_exp INTEGER NOT NULL,
    refresh_hash BLOB UNIQUE NOT NULL,
    refresh_exp INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS spent (
    hash BLOB PRIMARY KEY,
    session INTEGER NOT NULL REFERENCES sessions ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS modules (
    id INTEGER PRIMARY KEY,
    wasm BLOB NOT NULL,
    session_size INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS authlets (
    id INTEGER PRIMARY KEY,
    digest BLOB UNIQUE,
    module INTEGER NOT NULL REFERENCES modules,
    configuration BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS slots (
    child INTEGER NOT NULL REFERENCES authlets ON DELETE CASCADE,
    slot INTEGER NOT NULL,
    parent INTEGER REFERENCES authlets,
    subject TEXT REFERENCES subjects,
    PRIMARY KEY(child,slot),
    CHECK ((parent IS NULL) != (subject IS NULL)),
    CHECK (parent < child)
);
