-- Stop before changing any identity if a person has two links to one issuer.
DO $$
BEGIN
    IF EXISTS (
        SELECT FROM external_identities GROUP BY user_id, authority HAVING count(*) > 1
    ) THEN
        RAISE EXCEPTION 'multiple identities for a single provider require manual review';
    END IF;
END $$;
ALTER TABLE external_identities ADD CONSTRAINT one_identity_per_provider UNIQUE(user_id, authority);

ALTER TABLE worker_jobs DROP CONSTRAINT worker_jobs_kind_check,
    ADD CONSTRAINT worker_jobs_kind_check CHECK (kind IN (
        'edge','sample','verify','reset','release','invite','waitlist_invite',
        'confirm_email','email_changed','password_changed',
        'provider_verify','provider_existing','security_notice'));

-- The original session can rotate during reauthentication. A completion must
-- recheck the bound session and credential revision under the user lock.
CREATE TABLE provider_flows (
    id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    provider text NOT NULL,
    intent text NOT NULL,
    state_hash text UNIQUE,
    binding_hash text NOT NULL,
    client_id text NOT NULL,
    callback text NOT NULL,
    destination text NOT NULL,
    verifier text,
    nonce text,
    user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    session_id uuid,
    credential_revision bigint,
    target text,
    authority text COLLATE "C",
    subject text COLLATE "C",
    email_hint text,
    username_hint text,
    invite_hash text,
    contact_email text,
    contact_hash text,
    contact_job uuid,
    contact_user_id uuid REFERENCES users(id) ON DELETE SET NULL,
    contact_verified boolean NOT NULL DEFAULT false,
    signup_codes text[],
    contact_sent_at timestamptz,
    expires_at timestamptz NOT NULL
);
CREATE INDEX provider_flows_user ON provider_flows(user_id);
CREATE INDEX provider_flows_contact_user ON provider_flows(contact_user_id);
CREATE INDEX provider_flows_contact ON provider_flows(lower(contact_email)) WHERE contact_email IS NOT NULL;
CREATE INDEX provider_flows_expiry ON provider_flows(expires_at);

CREATE TABLE recovery_codes (
    user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    digest text NOT NULL,
    PRIMARY KEY(user_id,digest)
);
CREATE TABLE recovery_attempts (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    attempts integer NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX recovery_attempts_expiry ON recovery_attempts(expires_at);
CREATE TABLE recovery_tickets (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    digest text NOT NULL UNIQUE,
    code_digest text NOT NULL,
    revision bigint NOT NULL,
    pending text[] NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX recovery_tickets_expiry ON recovery_tickets(expires_at);
CREATE TABLE pending_recovery_codes (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    session_id uuid NOT NULL,
    digest text NOT NULL,
    revision bigint NOT NULL,
    pending text[] NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX pending_recovery_codes_expiry ON pending_recovery_codes(expires_at);

CREATE TABLE provider_controls (
    provider text PRIMARY KEY CHECK(provider IN ('google','github','password')),
    sign_in boolean NOT NULL DEFAULT false,
    link boolean NOT NULL DEFAULT false,
    signup boolean NOT NULL DEFAULT false,
    removal boolean NOT NULL DEFAULT false,
    CHECK (sign_in OR NOT (link OR signup)),
    CHECK (CASE WHEN provider='password' THEN NOT sign_in ELSE NOT removal END)
);
INSERT INTO provider_controls(provider) VALUES ('google'),('github'),('password');
CREATE TABLE provider_invitations (
    token_hash text PRIMARY KEY,
    provider text NOT NULL REFERENCES provider_controls(provider) CHECK(provider <> 'password'),
    user_id uuid REFERENCES users(id) ON DELETE CASCADE,
    subject_hash text NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX provider_invitations_expiry ON provider_invitations(expires_at);
CREATE INDEX provider_invitations_user ON provider_invitations(user_id);
