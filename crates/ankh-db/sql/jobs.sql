-- Product targets name immutable outbox rows and survive resource deletion.
-- An account job only needs the destination for a change of address.
CREATE TABLE IF NOT EXISTS worker_jobs (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind text NOT NULL CHECK (kind IN ('edge','sample','verify','reset','release',
        'invite','waitlist_invite','confirm_email','email_changed','password_changed')),
    target uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    next_attempt timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz,
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts BETWEEN 0 AND 8),
    state text NOT NULL DEFAULT 'queued' CHECK (state IN
        ('queued','running','accepted','cancelled','uncertain','quarantined')),
    reason text CHECK (reason IN ('stale','expired lease','temporary refusal',
        'failed','unknown result','attempt limit','superseded','budget')),
    lease uuid,
    lease_until timestamptz,
    address_revision bigint,
    credential_revision bigint,
    destination text,
    superseded boolean NOT NULL DEFAULT false,
    CHECK ((lease IS NOT NULL) = (state='running')),
    CHECK ((lease_until IS NOT NULL) = (state='running')),
    CHECK ((expires_at IS NULL) = (kind IN ('edge','sample'))),
    CHECK (destination IS NULL OR kind IN ('email_changed','confirm_email'))
);
CREATE UNIQUE INDEX IF NOT EXISTS job_product_target ON worker_jobs (kind,target)
    WHERE expires_at IS NULL;
CREATE INDEX IF NOT EXISTS job_target ON worker_jobs (kind,target,created_at DESC);
CREATE INDEX IF NOT EXISTS job_queue ON worker_jobs (next_attempt) WHERE state='queued';
CREATE INDEX IF NOT EXISTS job_leases ON worker_jobs (lease_until) WHERE state='running';
CREATE INDEX IF NOT EXISTS job_recent ON worker_jobs (created_at DESC);
-- Each key occupies one row regardless of the number of windows.
CREATE TABLE IF NOT EXISTS mail_budget (
    bucket text PRIMARY KEY,
    started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    used integer NOT NULL CHECK (used>0)
);
