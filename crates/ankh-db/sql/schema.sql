-- Canonical PostgreSQL schema for Ankh identity data.
CREATE TABLE IF NOT EXISTS ankh_schema_version (
    version INTEGER PRIMARY KEY
);

CREATE TABLE IF NOT EXISTS ankh_settings (
    id INTEGER PRIMARY KEY,
    waitlist_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Namespaces provide a shared name registry for users and organizations.
-- A name can belong to either a user or an org, but not both.
CREATE TABLE IF NOT EXISTS namespaces (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL CHECK (kind IN ('user', 'org')),
    tier TEXT NOT NULL DEFAULT 'free' CHECK (tier IN ('free', 'pro')),
    limits_override JSONB,
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended')),
    gen BIGINT NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (name = lower(name)),
    CHECK (char_length(name) BETWEEN 3 AND 39),
    CHECK (name ~ '^[a-z0-9][a-z0-9-]*[a-z0-9]$'),
    CHECK (position('--' in name) = 0)
);

CREATE TABLE IF NOT EXISTS users (
    id UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
    email TEXT PRIMARY KEY,
    namespace_id UUID NOT NULL UNIQUE REFERENCES namespaces(id) ON DELETE RESTRICT,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- Account state. `AccountState::from_columns` in ankh-db folds these columns
-- into the state. The statements below add them to a new table and upgrade a
-- schema version 1 table, whose `waitlist_status` and `email_verified_at`
-- columns they fold into the state and then drop. Each statement is
-- idempotent.
ALTER TABLE users ADD COLUMN IF NOT EXISTS account_state TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS verified_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS suspended_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS suspended_from TEXT;

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_schema = current_schema()
          AND table_name = 'users'
          AND column_name = 'waitlist_status'
    ) THEN
        UPDATE users
        SET verified_at = email_verified_at,
            account_state = CASE
                WHEN email_verified_at IS NULL AND waitlist_status = 'waitlisted'
                    THEN 'unverified_waitlisted'
                WHEN email_verified_at IS NULL THEN 'unverified'
                WHEN waitlist_status = 'waitlisted' THEN 'verified_waitlisted'
                ELSE 'active'
            END
        WHERE account_state IS NULL;
        ALTER TABLE users DROP COLUMN waitlist_status;
        ALTER TABLE users DROP COLUMN email_verified_at;
    END IF;
END
$$;

UPDATE users SET account_state = 'unverified' WHERE account_state IS NULL;
ALTER TABLE users ALTER COLUMN account_state SET DEFAULT 'unverified';
ALTER TABLE users ALTER COLUMN account_state SET NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'users_account_state_valid'
          AND conrelid = 'users'::regclass
    ) THEN
        ALTER TABLE users ADD CONSTRAINT users_account_state_valid CHECK (
            (account_state IN ('unverified', 'unverified_waitlisted')
                AND verified_at IS NULL
                AND suspended_at IS NULL
                AND suspended_from IS NULL)
            OR (account_state IN ('verified_waitlisted', 'active')
                AND verified_at IS NOT NULL
                AND suspended_at IS NULL
                AND suspended_from IS NULL)
            OR (account_state = 'suspended'
                AND suspended_at IS NOT NULL
                AND suspended_from IN (
                    'unverified', 'unverified_waitlisted', 'verified_waitlisted', 'active'
                )
                AND (suspended_from IN ('verified_waitlisted', 'active'))
                    = (verified_at IS NOT NULL))
        );
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS sessions (
    id UUID UNIQUE NOT NULL DEFAULT gen_random_uuid(),
    token_hash TEXT PRIMARY KEY,
    email TEXT NOT NULL REFERENCES users(email) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    touched_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS device_auth_grants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL UNIQUE,
    code_challenge TEXT NOT NULL,
    state TEXT NOT NULL,
    redirect_port INTEGER NOT NULL,
    device_name TEXT NOT NULL,
    platform TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    CHECK (redirect_port > 0 AND redirect_port <= 65535)
);

CREATE TABLE IF NOT EXISTS device_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    device_name TEXT NOT NULL,
    platform TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS tokens (
    token_hash TEXT PRIMARY KEY,
    email TEXT NOT NULL REFERENCES users(email) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS tokens_email_kind_idx ON tokens(email, kind);

CREATE TABLE IF NOT EXISTS invites (
    token_hash TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS invites_email_idx ON invites(email);
CREATE INDEX IF NOT EXISTS sessions_email_idx ON sessions(email);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS device_auth_grants_user_id_idx ON device_auth_grants(user_id);
CREATE INDEX IF NOT EXISTS device_auth_grants_expires_at_idx ON device_auth_grants(expires_at);
CREATE INDEX IF NOT EXISTS device_sessions_user_id_idx ON device_sessions(user_id);
CREATE INDEX IF NOT EXISTS device_sessions_expires_at_idx ON device_sessions(expires_at);

-- Sysadmin authentication tables are separate from user auth.
CREATE TABLE IF NOT EXISTS sysadmins (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_login_at TIMESTAMPTZ,
    disabled_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS sysadmin_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sysadmin_id UUID NOT NULL REFERENCES sysadmins(id) ON DELETE CASCADE,
    token_hash TEXT UNIQUE NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS sysadmin_tokens_sysadmin_id_idx ON sysadmin_tokens(sysadmin_id);
CREATE INDEX IF NOT EXISTS sysadmin_tokens_expires_at_idx ON sysadmin_tokens(expires_at);

-- Organizations are shared workspaces with membership and roles.
CREATE TABLE IF NOT EXISTS organizations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    namespace_id UUID NOT NULL UNIQUE REFERENCES namespaces(id) ON DELETE RESTRICT,
    display_name TEXT,
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CHECK (display_name IS NULL OR char_length(display_name) <= 100)
);

-- Organization membership with roles.
CREATE TABLE IF NOT EXISTS org_members (
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member')),
    added_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (org_id, user_id)
);

-- Enforce exactly one owner per organization.
CREATE UNIQUE INDEX IF NOT EXISTS org_single_owner ON org_members (org_id) WHERE role = 'owner';
CREATE INDEX IF NOT EXISTS org_members_user_id_idx ON org_members(user_id);

-- Organization invitations.
CREATE TABLE IF NOT EXISTS org_invites (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    token_hash TEXT NOT NULL UNIQUE,
    org_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    invited_by UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    accepted_by UUID REFERENCES users(id) ON DELETE SET NULL,
    CHECK (email = lower(email))
);

-- Only one pending (not accepted, not revoked) invite per org and email.
CREATE UNIQUE INDEX IF NOT EXISTS org_invites_pending_email
    ON org_invites (org_id, email)
    WHERE accepted_at IS NULL AND revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS org_invites_org_id_idx ON org_invites(org_id);
CREATE INDEX IF NOT EXISTS org_invites_email_idx ON org_invites(email);
CREATE INDEX IF NOT EXISTS org_invites_expires_at_idx ON org_invites(expires_at);

-- Catalog installation. Seed the reserved key only when creating this table.
DO $$
BEGIN
    IF to_regclass('public.email_topics') IS NULL THEN
        CREATE TABLE email_topics (
            key text PRIMARY KEY CHECK (key COLLATE "C" ~ '^[a-z0-9]+(-[a-z0-9]+)*$'
                                       AND char_length(key) <= 64),
            label text NOT NULL CHECK (char_length(btrim(label)) BETWEEN 1 AND 100),
            created_at timestamptz NOT NULL DEFAULT now(),
            changed_at timestamptz NOT NULL DEFAULT now(),
            changed_by uuid,
            retired_at timestamptz,
            CHECK (key <> 'users' OR (retired_at IS NULL AND label = 'All users'))
        );
        INSERT INTO email_topics (key, label) VALUES ('users', 'All users');
    END IF;
END $$;

CREATE OR REPLACE FUNCTION email_keep_retired_topic() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'a retired email topic cannot change';
END $$;

CREATE OR REPLACE TRIGGER email_topic_retired
    BEFORE UPDATE ON email_topics FOR EACH ROW
    WHEN (OLD.retired_at IS NOT NULL)
    EXECUTE FUNCTION email_keep_retired_topic();

CREATE TABLE IF NOT EXISTS email_subscriptions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    topic text NOT NULL CHECK (topic <> ''),
    address text NOT NULL CHECK (btrim(address) <> ''),
    started_at timestamptz NOT NULL DEFAULT now(),
    ended_at timestamptz,
    started_via text NOT NULL,
    started_by uuid,
    ended_via text,
    ended_by uuid,
    CONSTRAINT email_subscriptions_topic_fk FOREIGN KEY (topic) REFERENCES email_topics(key) ON DELETE RESTRICT,
    CONSTRAINT email_optional_topic CHECK (topic <> 'users'),
    CONSTRAINT email_start_source CHECK (started_via IN ('user', 'admin', 'default')),
    CONSTRAINT email_start_actor CHECK ((started_via = 'admin') = (started_by IS NOT NULL)),
    CONSTRAINT email_end_time CHECK ((ended_at IS NULL) = (ended_via IS NULL)),
    CONSTRAINT email_end_source CHECK (ended_via IN ('user', 'admin', 'link')),
    CONSTRAINT email_end_actor CHECK ((ended_via IS NOT DISTINCT FROM 'admin') = (ended_by IS NOT NULL)),
    UNIQUE (id, topic),
    CHECK (ended_at IS NULL OR ended_at >= started_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS email_active_subscription
    ON email_subscriptions (user_id, topic) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS email_subscribers_by_topic
    ON email_subscriptions (topic, id) WHERE ended_at IS NULL;

CREATE INDEX IF NOT EXISTS email_subscription_history
    ON email_subscriptions (user_id, topic, started_at);

CREATE TABLE IF NOT EXISTS email_dispatch_control (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    mode text NOT NULL CHECK (mode IN ('off', 'test', 'live')),
    revision bigint NOT NULL CHECK (revision > 0),
    actor_id uuid NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT now(),
    next_claim_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS email_releases (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    topic text NOT NULL,
    CONSTRAINT email_releases_topic_fk FOREIGN KEY (topic) REFERENCES email_topics(key) ON DELETE RESTRICT,
    release_key text NOT NULL CHECK (release_key <> ''),
    subject text NOT NULL,
    markdown text NOT NULL,
    text_template text NOT NULL,
    html_template text NOT NULL,
    sender text NOT NULL CHECK (sender <> ''),
    exclusions jsonb NOT NULL DEFAULT '{}',
    audience_size bigint NOT NULL CHECK (audience_size >= 0),
    state text NOT NULL DEFAULT 'draft' CHECK (state IN
        ('draft', 'discarded', 'confirmed', 'cancelled')),
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    confirmed_by uuid,
    confirmed_at timestamptz,
    cancelled_by uuid,
    cancelled_at timestamptz,
    CHECK ((cancelled_at IS NULL) = (cancelled_by IS NULL)),
    CHECK ((state = 'cancelled') = (cancelled_at IS NOT NULL)),
    UNIQUE (id, topic),
    CHECK (jsonb_typeof(exclusions) = 'object'),
    CHECK ((confirmed_at IS NULL) = (confirmed_by IS NULL)),
    CHECK ((state IN ('draft', 'discarded')) = (confirmed_at IS NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS email_release_key
    ON email_releases (topic, release_key) WHERE state <> 'discarded';

CREATE TABLE IF NOT EXISTS email_recipients (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    release_id uuid NOT NULL,
    topic text NOT NULL,
    subscription_id uuid,
    test_id uuid UNIQUE,
    state text NOT NULL CHECK (state IN
        ('frozen', 'pending', 'in-flight', 'accepted', 'skipped', 'failed')),
    reason text,
    account_id uuid REFERENCES users(id) ON DELETE CASCADE,
    account_address text,
    CONSTRAINT email_recipient_target CHECK (
        (topic <> 'users' AND test_id IS NULL AND subscription_id IS NOT NULL
         AND account_id IS NULL AND account_address IS NULL)
        OR (subscription_id IS NULL AND account_id IS NOT NULL
            AND account_address IS NOT NULL AND btrim(account_address) <> ''
            AND (topic = 'users' OR test_id IS NOT NULL))
    ),
    FOREIGN KEY (release_id, topic)
        REFERENCES email_releases(id, topic),
    FOREIGN KEY (subscription_id, topic)
        REFERENCES email_subscriptions(id, topic) ON DELETE CASCADE,
    CHECK (test_id IS NULL OR state IN ('in-flight', 'accepted', 'failed'))
);
CREATE INDEX IF NOT EXISTS email_recipient_account ON email_recipients(account_id)
    WHERE account_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS email_release_account
    ON email_recipients(release_id, account_id)
    WHERE test_id IS NULL AND account_id IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS email_open_test
    ON email_recipients (release_id) WHERE test_id IS NOT NULL AND state = 'in-flight';
CREATE UNIQUE INDEX IF NOT EXISTS email_release_member
    ON email_recipients (release_id, subscription_id) WHERE test_id IS NULL;
CREATE INDEX IF NOT EXISTS email_subscriber_state
    ON email_recipients (release_id, state, id) WHERE test_id IS NULL;
CREATE INDEX IF NOT EXISTS email_member_work
    ON email_recipients (subscription_id, state);

CREATE TABLE IF NOT EXISTS email_attempts (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    recipient_id uuid NOT NULL REFERENCES email_recipients(id) ON DELETE CASCADE,
    attempt_no integer NOT NULL CHECK (attempt_no > 0),
    unsubscribe_digest bytea UNIQUE CHECK (octet_length(unsubscribe_digest) = 32),
    actor_id uuid NOT NULL,
    started_at timestamptz NOT NULL DEFAULT now(),
    deadline timestamptz NOT NULL,
    outcome text NOT NULL CHECK (outcome IN
        ('in-flight', 'accepted', 'temporary', 'permanent')),
    provider_id text,
    error_code text CHECK (btrim(error_code) <> ''),
    resolved_by uuid,
    resolved_at timestamptz,
    evidence_ref text CHECK (btrim(evidence_ref) <> ''),
    retry_requested boolean NOT NULL DEFAULT false,
    CHECK ((resolved_at IS NULL) = (resolved_by IS NULL)),
    CHECK (outcome <> 'temporary' OR evidence_ref IS NOT NULL OR error_code IS NOT NULL),
    CHECK (NOT retry_requested OR (outcome = 'temporary' AND resolved_by IS NOT NULL)),
    CHECK (evidence_ref IS NULL OR resolved_by IS NOT NULL),
    CHECK (resolved_by IS NULL OR (outcome <> 'in-flight' AND
        (evidence_ref IS NOT NULL OR (retry_requested AND error_code IS NOT NULL)))),
    finished_at timestamptz,
    UNIQUE (recipient_id, attempt_no),
    CHECK (deadline > started_at),
    CHECK (finished_at IS NULL OR finished_at >= started_at),
    CHECK ((outcome = 'in-flight') = (finished_at IS NULL)),
    CHECK ((outcome = 'accepted') = (provider_id IS NOT NULL))
);
CREATE UNIQUE INDEX IF NOT EXISTS email_blocking_attempt
    ON email_attempts (recipient_id)
    WHERE outcome IN ('in-flight', 'accepted');

CREATE TABLE IF NOT EXISTS email_deleted_counts (
    release_id uuid NOT NULL REFERENCES email_releases(id),
    state text NOT NULL CHECK (state IN
        ('accepted', 'skipped', 'failed', 'unknown', 'removed')),
    total bigint NOT NULL CHECK (total > 0),
    PRIMARY KEY (release_id, state)
);

CREATE OR REPLACE FUNCTION email_count_deleted_recipient()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    INSERT INTO email_deleted_counts (release_id, state, total)
    SELECT release_id, CASE
        WHEN state IN ('frozen', 'pending') THEN 'removed'
        WHEN state = 'in-flight' THEN 'unknown'
        ELSE state END, count(*)
    FROM deleted_rows
    WHERE test_id IS NULL
    GROUP BY 1, 2 ORDER BY 1, 2
    ON CONFLICT (release_id, state) DO UPDATE
        SET total = email_deleted_counts.total + EXCLUDED.total;
    RETURN NULL;
END
$$;

DROP TRIGGER IF EXISTS email_recipient_deleted ON email_recipients;
CREATE TRIGGER email_recipient_deleted AFTER DELETE ON email_recipients
    REFERENCING OLD TABLE AS deleted_rows
    FOR EACH STATEMENT EXECUTE FUNCTION email_count_deleted_recipient();

-- A link belongs to a subscriber delivery. Account notices and tests have none.
CREATE OR REPLACE FUNCTION email_check_attempt_target()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF (NEW.unsubscribe_digest IS NOT NULL) IS DISTINCT FROM
       (SELECT subscription_id IS NOT NULL FROM email_recipients WHERE id = NEW.recipient_id) THEN
        RAISE EXCEPTION 'attempt digest does not match recipient target' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE TRIGGER email_attempt_target BEFORE INSERT OR UPDATE OF recipient_id, unsubscribe_digest
    ON email_attempts FOR EACH ROW EXECUTE FUNCTION email_check_attempt_target();
