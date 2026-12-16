BEGIN IMMEDIATE;
CREATE TABLE scopes (
    name TEXT PRIMARY KEY,
    members TEXT NOT NULL CHECK(json_type(members) = 'array'),
    shared INTEGER NOT NULL,
    offline INTEGER NOT NULL,
    default_image TEXT REFERENCES instances(id) ON DELETE SET NULL
) STRICT;
CREATE TABLE instances (
    id TEXT PRIMARY KEY CHECK(length(id) = 24 AND id NOT GLOB '*[^0-9a-f]*'),
    kind TEXT NOT NULL CHECK(kind IN ('vm','image')),
    settings TEXT NOT NULL CHECK(json_valid(settings) AND settings->>'id' IS id),
    scope TEXT GENERATED ALWAYS AS (settings->>'scope') NOT NULL REFERENCES scopes(name),
    name TEXT GENERATED ALWAYS AS (nullif(settings->>'name','')),
    state TEXT GENERATED ALWAYS AS (CASE WHEN kind='image' THEN 'frozen'
        WHEN settings->>'running' THEN 'running' ELSE 'stopped' END),
    donor TEXT GENERATED ALWAYS AS (settings->>'attached') UNIQUE REFERENCES instances(id),
    public INTEGER NOT NULL DEFAULT 0,
    filesystem TEXT,
    UNIQUE(scope,name),
    CHECK(kind='image' OR (name IS NOT NULL AND NOT public AND filesystem IS NULL)),
    CHECK(kind='vm' OR (NOT (settings->>'running') AND donor IS NULL))
) STRICT;
CREATE UNIQUE INDEX public_names ON instances(name) WHERE public;
CREATE TABLE shares (
    image TEXT NOT NULL REFERENCES instances(id) ON DELETE CASCADE,
    scope TEXT NOT NULL REFERENCES scopes(name),
    PRIMARY KEY(image,scope)
) STRICT;
CREATE TABLE keys (
    hash TEXT PRIMARY KEY,
    scope TEXT NOT NULL REFERENCES scopes(name)
) STRICT;
CREATE TABLE defaults (
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    global_image TEXT REFERENCES instances(id) ON DELETE SET NULL
) STRICT;
INSERT INTO defaults VALUES (1,NULL);
PRAGMA user_version=1;
COMMIT;
