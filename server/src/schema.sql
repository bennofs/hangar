BEGIN IMMEDIATE;
CREATE TABLE scopes (
    name TEXT PRIMARY KEY,
    members TEXT NOT NULL CHECK(json_type(members) = 'array'),
    shared INTEGER NOT NULL,
    relai INTEGER NOT NULL,
    relai_config TEXT NOT NULL
) STRICT;
INSERT INTO scopes VALUES ('global','[]',0,0,'');
CREATE TABLE instances (
    id TEXT PRIMARY KEY CHECK(length(id) = 24 AND id NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('vm','image')),
    settings TEXT NOT NULL CHECK(json_valid(settings) AND settings->>'id' IS id),
    scope TEXT GENERATED ALWAYS AS (settings->>'scope') NOT NULL REFERENCES scopes(name),
    name TEXT GENERATED ALWAYS AS (nullif(settings->>'name','')),
    state TEXT GENERATED ALWAYS AS (CASE WHEN kind='image' THEN 'frozen'
        WHEN settings->>'running' THEN 'running' ELSE 'stopped' END),
    donor TEXT GENERATED ALWAYS AS (settings->>'attached') UNIQUE REFERENCES instances(id),
    filesystem TEXT,
    UNIQUE(scope,name),
    CHECK(kind='image' OR (name IS NOT NULL AND scope <> 'global' AND filesystem IS NULL)),
    CHECK(kind='vm' OR (NOT (settings->>'running') AND donor IS NULL))
) STRICT;
CREATE TABLE keys (
    hash TEXT PRIMARY KEY,
    scope TEXT NOT NULL REFERENCES scopes(name)
) STRICT;
PRAGMA user_version=2;
COMMIT;
