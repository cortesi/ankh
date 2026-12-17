-- Pinpoint 2. Keep attachment bytes in the report transaction.
CREATE TABLE bug_reports (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    sender_label TEXT NOT NULL,
    kind TEXT NOT NULL,
    manifest JSONB NOT NULL,
    manifest_sha256 TEXT NOT NULL CHECK (manifest_sha256 ~ '^[0-9a-f]{64}$'),
    bundle_size BIGINT NOT NULL CHECK (bundle_size BETWEEN 0 AND 8388608),
    triage_state TEXT NOT NULL DEFAULT 'new'
        CHECK (triage_state IN ('new', 'triaged', 'archived')),
    triage_note TEXT,
    received_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    triage_changed_at TIMESTAMPTZ
);

CREATE INDEX bug_reports_user_id_idx ON bug_reports(user_id);
CREATE INDEX bug_reports_triage_state_idx
    ON bug_reports(triage_state, received_at);

CREATE TABLE bug_report_parts (
    report_id UUID NOT NULL REFERENCES bug_reports(id) ON DELETE CASCADE,
    position INTEGER NOT NULL CHECK (position >= 0),
    part_id TEXT NOT NULL,
    media_type TEXT NOT NULL,
    size BIGINT NOT NULL CHECK (size >= 0),
    sha256 TEXT NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    content BYTEA NOT NULL CHECK (octet_length(content) = size),
    PRIMARY KEY (report_id, position),
    UNIQUE (report_id, part_id)
);
