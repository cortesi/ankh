-- The pinpoint schema. The product applies it after the Ankh identity schema,
-- and before its own product schema. Each statement is idempotent.
CREATE TABLE IF NOT EXISTS pinpoint_schema_version (
    version INTEGER PRIMARY KEY
);

-- One row for each bug report. The ID is the report ID of the client, which is
-- also the idempotency key of the upload.
--
-- The account link is `user_id`. The deletion of an Ankh user sets it to NULL,
-- so the deletion does not fail on the foreign key. `sender_label` does not
-- identify the user: it names the platform of the device session of the
-- submit, such as `macos`.
CREATE TABLE IF NOT EXISTS bug_reports (
    id UUID PRIMARY KEY,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    sender_label TEXT NOT NULL,
    kind TEXT NOT NULL,
    manifest JSONB NOT NULL,
    manifest_sha256 TEXT NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    bundle_size BIGINT NOT NULL CHECK (bundle_size >= 0),
    triage_state TEXT NOT NULL DEFAULT 'new'
        CHECK (triage_state IN ('new', 'triaged', 'archived')),
    triage_note TEXT,
    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    triage_changed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS bug_reports_user_id_idx ON bug_reports(user_id);
CREATE INDEX IF NOT EXISTS bug_reports_triage_state_idx
    ON bug_reports(triage_state, received_at);

-- One row for each part of a bug report, in manifest order. The bytes are in
-- the blob store under `blob_key`.
CREATE TABLE IF NOT EXISTS bug_report_parts (
    report_id UUID NOT NULL REFERENCES bug_reports(id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK (position >= 0),
    part_id TEXT NOT NULL,
    media_type TEXT NOT NULL,
    size BIGINT NOT NULL CHECK (size >= 0),
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    blob_key TEXT NOT NULL UNIQUE,
    PRIMARY KEY (report_id, position),
    UNIQUE (report_id, part_id)
);
