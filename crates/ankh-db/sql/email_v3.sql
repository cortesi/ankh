CREATE TABLE IF NOT EXISTS email_subscriptions (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    topic text NOT NULL CHECK (topic <> ''),
    address text NOT NULL CHECK (btrim(address) <> ''),
    started_at timestamptz NOT NULL DEFAULT now(),
    ended_at timestamptz,
    UNIQUE (id, user_id, topic),
    UNIQUE (id, topic),
    CHECK (ended_at IS NULL OR ended_at >= started_at)
);

CREATE UNIQUE INDEX IF NOT EXISTS email_active_subscription
    ON email_subscriptions (user_id, topic) WHERE ended_at IS NULL;
CREATE INDEX IF NOT EXISTS email_subscribers_by_topic
    ON email_subscriptions (topic, id) WHERE ended_at IS NULL;

CREATE INDEX IF NOT EXISTS email_subscription_history
    ON email_subscriptions (user_id, topic, started_at);

CREATE TABLE IF NOT EXISTS email_decisions (
    user_id uuid NOT NULL,
    topic text NOT NULL,
    revision bigint NOT NULL CHECK (revision > 0),
    subscription_id uuid NOT NULL,
    subscribed boolean NOT NULL,
    source text NOT NULL CHECK (source IN
        ('settings', 'direct-request', 'admin-opt-out', 'link')),
    actor_id uuid,
    requested_on date,
    consent_version text,
    consent_text text,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, topic, revision),
    FOREIGN KEY (subscription_id, user_id, topic)
        REFERENCES email_subscriptions(id, user_id, topic) ON DELETE CASCADE,
    CHECK ((source IN ('direct-request', 'admin-opt-out')) = (actor_id IS NOT NULL)),
    CHECK (requested_on IS NULL OR source = 'direct-request'),
    CHECK (source = 'settings' OR subscribed = (source = 'direct-request')),
    CHECK ((source = 'settings') = (consent_version IS NOT NULL)),
    CHECK ((source = 'settings') = (consent_text IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS email_decision_subscription
    ON email_decisions (subscription_id);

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
    subscription_id uuid NOT NULL,
    test_id uuid UNIQUE,
    state text NOT NULL CHECK (state IN
        ('frozen', 'pending', 'in-flight', 'accepted', 'skipped', 'failed')),
    reason text,
    FOREIGN KEY (release_id, topic)
        REFERENCES email_releases(id, topic),
    FOREIGN KEY (subscription_id, topic)
        REFERENCES email_subscriptions(id, topic) ON DELETE CASCADE,
    CHECK (test_id IS NULL OR state IN ('in-flight', 'accepted', 'failed'))
);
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
    unsubscribe_digest bytea NOT NULL UNIQUE CHECK (octet_length(unsubscribe_digest) = 32),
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
