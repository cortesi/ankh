CREATE TABLE schema_migrations (
    component text NOT NULL,
    version integer NOT NULL CHECK (version > 0),
    checksum text NOT NULL CHECK (checksum ~ '^[0-9a-f]{64}$'),
    applied_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY(component,version)
);
