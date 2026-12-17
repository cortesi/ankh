-- Run once in the migration transaction, after products detach dependent views.
-- Preserve the old keys until each transformed row has been checked.
LOCK TABLE users, sessions, tokens, device_sessions, device_auth_grants IN ACCESS EXCLUSIVE MODE;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM users WHERE email = '' OR email <> lower(btrim(email)))
       OR EXISTS (SELECT 1 FROM users GROUP BY lower(btrim(email)) HAVING count(*) > 1) THEN
        RAISE EXCEPTION 'invalid or duplicate normalized contact address';
    END IF;
    IF EXISTS (SELECT 1 FROM users u LEFT JOIN namespaces n ON n.id=u.namespace_id
               WHERE n.kind IS DISTINCT FROM 'user')
       OR EXISTS (SELECT 1 FROM organizations o LEFT JOIN namespaces n ON n.id=o.namespace_id
                  WHERE n.kind IS DISTINCT FROM 'org' OR NOT EXISTS (
                      SELECT FROM org_members m JOIN users u ON m.user_id=u.id
                      WHERE m.org_id=o.id AND m.role='owner')) THEN
        RAISE EXCEPTION 'invalid account namespace or ownerless organization';
    END IF;
    IF EXISTS (SELECT 1 FROM users WHERE password_hash <> '!' AND password_hash !~
        '^\$argon2id\$v=19\$m=[1-9][0-9]*,t=[1-9][0-9]*,p=[1-9][0-9]*\$[A-Za-z0-9+/]{11,}\$[A-Za-z0-9+/]{6,}$') THEN
        RAISE EXCEPTION 'unsupported account password format';
    END IF;
    IF EXISTS (SELECT FROM users WHERE
        (account_state = 'suspended') IS DISTINCT FROM (suspended_from IS NOT NULL)) THEN
        RAISE EXCEPTION 'missing or inconsistent standing during suspension';
    END IF;
END $$;

CREATE TEMP TABLE migration_users ON COMMIT DROP AS TABLE users;
CREATE TEMP TABLE migration_sessions ON COMMIT DROP AS TABLE sessions;
CREATE TEMP TABLE migration_tokens ON COMMIT DROP AS TABLE tokens;
CREATE TEMP TABLE migration_devices ON COMMIT DROP AS TABLE device_sessions;
CREATE TEMP TABLE migration_grants ON COMMIT DROP AS TABLE device_auth_grants;

ALTER TABLE users
    ADD COLUMN waitlisted boolean,
    ADD COLUMN kind text NOT NULL DEFAULT 'person' CHECK (kind IN ('person','operator_test')),
    ADD COLUMN credential_revision bigint NOT NULL DEFAULT 1 CHECK (credential_revision > 0),
    ADD COLUMN address_revision bigint NOT NULL DEFAULT 1 CHECK (address_revision > 0),
    ADD CONSTRAINT users_contact_normalized CHECK (email <> '' AND email = lower(btrim(email)));
UPDATE users SET
    waitlisted = coalesce(suspended_from,account_state) IN ('unverified_waitlisted','verified_waitlisted'),
    kind = CASE password_hash WHEN '!' THEN 'operator_test' ELSE 'person' END;
ALTER TABLE users ALTER COLUMN waitlisted SET NOT NULL, ALTER COLUMN waitlisted SET DEFAULT false;

CREATE FUNCTION account_state(verified_at timestamptz, waitlisted boolean, suspended_at timestamptz)
RETURNS text LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT CASE
        WHEN suspended_at IS NOT NULL THEN 'suspended'
        WHEN waitlisted AND verified_at IS NULL THEN 'unverified_waitlisted'
        WHEN waitlisted THEN 'verified_waitlisted'
        WHEN verified_at IS NULL THEN 'unverified'
        ELSE 'active'
    END
$$;

ALTER TABLE sessions ADD COLUMN user_id uuid, ADD COLUMN issuance_method text,
    ADD COLUMN authenticated_at timestamptz, ADD COLUMN authenticated_revision bigint,
    ADD CHECK ((authenticated_at IS NULL) = (authenticated_revision IS NULL));
UPDATE sessions s SET user_id = u.id FROM users u WHERE s.email=u.email;
ALTER TABLE sessions ALTER COLUMN user_id SET NOT NULL;
ALTER TABLE device_sessions ADD COLUMN issuance_method text;

ALTER TABLE tokens ADD COLUMN user_id uuid, ADD COLUMN address_revision bigint,
    ADD COLUMN credential_revision bigint, ADD COLUMN destination text,
    ADD CHECK (kind IN ('email_verification','password_reset','email_change')),
    ADD CHECK ((kind='email_change') = (destination IS NOT NULL)),
    ADD CONSTRAINT tokens_revision_binding CHECK ((kind<>'email_verification') = (credential_revision IS NOT NULL)) NOT VALID;
UPDATE tokens t SET user_id=u.id, address_revision=u.address_revision,
    credential_revision=CASE WHEN t.kind='password_reset' THEN u.credential_revision END
FROM users u WHERE t.email=u.email;
ALTER TABLE tokens ALTER COLUMN user_id SET NOT NULL, ALTER COLUMN address_revision SET NOT NULL,
    VALIDATE CONSTRAINT tokens_revision_binding;

-- Detach and restore UUID foreign keys, including product references, so they
-- depend on the new primary key instead of a second unique index.
ALTER TABLE sessions DROP CONSTRAINT sessions_email_fkey, DROP CONSTRAINT sessions_pkey,
    DROP CONSTRAINT sessions_id_key, ADD PRIMARY KEY (id), ADD UNIQUE (token_hash);
ALTER TABLE tokens DROP CONSTRAINT tokens_email_fkey;
DO $$
DECLARE
    fk record;
    definitions text[] := '{}';
    ddl text;
BEGIN
    FOR fk IN
        SELECT c.conrelid::regclass AS relation, c.conname, pg_get_constraintdef(c.oid) AS definition
        FROM pg_constraint c JOIN pg_constraint k ON c.conindid=k.conindid
        WHERE c.contype='f' AND c.confrelid='users'::regclass
          AND k.conrelid='users'::regclass AND k.conname='users_id_key' AND k.contype='u'
        ORDER BY c.conrelid, c.conname
    LOOP
        definitions := array_append(definitions,format('ALTER TABLE %s ADD CONSTRAINT %I %s',
                                                       fk.relation,fk.conname,fk.definition));
        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I',fk.relation,fk.conname);
    END LOOP;
    ALTER TABLE users DROP CONSTRAINT users_pkey, DROP CONSTRAINT users_id_key,
        ADD PRIMARY KEY (id), ADD UNIQUE (email);
    FOREACH ddl IN ARRAY definitions LOOP
        EXECUTE ddl;
    END LOOP;
END $$;

ALTER TABLE sessions ADD FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
ALTER TABLE tokens ADD FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE;
CREATE INDEX sessions_user_id_idx ON sessions(user_id);
CREATE INDEX tokens_user_id_kind_idx ON tokens(user_id,kind);

CREATE TABLE password_credentials (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    password_hash text NOT NULL CHECK (password_hash <> '!'),
    changed_at timestamptz
);
INSERT INTO password_credentials (user_id,password_hash)
SELECT id,password_hash FROM users WHERE kind='person';

CREATE TABLE external_identities (
    authority text COLLATE "C" NOT NULL CHECK (authority <> ''),
    subject text COLLATE "C" NOT NULL CHECK (subject <> ''),
    user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    linked_at timestamptz NOT NULL DEFAULT CURRENT_TIMESTAMP,
    PRIMARY KEY (authority,subject)
);
CREATE INDEX external_identities_user_id_idx ON external_identities(user_id);

CREATE TEMP TABLE migration_revoked_devices (
    user_id uuid NOT NULL,
    session_id uuid NOT NULL,
    PRIMARY KEY (user_id,session_id)
) ON COMMIT DROP;
WITH revoked AS (
    UPDATE device_sessions d SET revoked_at=CURRENT_TIMESTAMP FROM users u
    WHERE d.user_id=u.id AND u.kind='person' AND d.revoked_at IS NULL
    RETURNING d.user_id,d.id
)
INSERT INTO migration_revoked_devices SELECT * FROM revoked;
UPDATE device_auth_grants g SET consumed_at=CURRENT_TIMESTAMP FROM users u
WHERE g.user_id=u.id AND u.kind='person' AND g.consumed_at IS NULL;

DO $$
BEGIN
    IF EXISTS (
        SELECT FROM migration_users m FULL JOIN users u USING(id)
        LEFT JOIN password_credentials p ON p.user_id=u.id
        WHERE (u.id,u.namespace_id,u.email,u.created_at,u.verified_at,u.suspended_at,
               u.kind='operator_test',p.password_hash,u.credential_revision,u.address_revision,
               account_state(u.verified_at,u.waitlisted,u.suspended_at),
               account_state(u.verified_at,u.waitlisted,NULL))
          IS DISTINCT FROM
              (m.id,m.namespace_id,m.email,m.created_at,m.verified_at,m.suspended_at,
               m.password_hash='!',nullif(m.password_hash,'!'),1::bigint,1::bigint,
               m.account_state,coalesce(m.suspended_from,m.account_state))
    ) THEN RAISE EXCEPTION 'account conversion mismatch'; END IF;
    IF EXISTS (
        SELECT FROM migration_sessions m FULL JOIN sessions s USING(id)
        LEFT JOIN users u ON u.id=s.user_id
        WHERE (s.id,s.token_hash,u.email,s.created_at,s.touched_at,s.expires_at,s.revoked_at)
              IS DISTINCT FROM (m.id,m.token_hash,m.email,m.created_at,m.touched_at,m.expires_at,m.revoked_at)
           OR s.authenticated_at IS NOT NULL OR s.issuance_method IS NOT NULL
    ) THEN RAISE EXCEPTION 'session conversion mismatch'; END IF;
    IF EXISTS (
        SELECT FROM migration_tokens m FULL JOIN tokens t USING(token_hash)
        LEFT JOIN users u ON u.id=t.user_id
        WHERE (t.token_hash,u.email,t.kind,t.created_at,t.expires_at,t.address_revision,t.credential_revision)
              IS DISTINCT FROM (m.token_hash,m.email,m.kind,m.created_at,m.expires_at,1::bigint,
                                CASE WHEN m.kind='password_reset' THEN 1::bigint END)
    ) THEN RAISE EXCEPTION 'action token conversion mismatch'; END IF;
    IF EXISTS (
        SELECT FROM migration_devices m FULL JOIN device_sessions d USING(id)
        LEFT JOIN users u ON u.id=m.user_id
        LEFT JOIN migration_revoked_devices r ON (r.user_id,r.session_id)=(m.user_id,m.id)
        WHERE u.id IS NULL OR d.id IS NULL
           OR (m.revoked_at IS NULL AND u.kind='person') <> (r.session_id IS NOT NULL)
           OR d.revoked_at IS DISTINCT FROM CASE WHEN r.session_id IS NOT NULL
                                                 THEN CURRENT_TIMESTAMP ELSE m.revoked_at END
           OR to_jsonb(m)-'revoked_at' <> to_jsonb(d)-'revoked_at'-'issuance_method'
    ) OR EXISTS (
        SELECT FROM migration_grants m FULL JOIN device_auth_grants g USING(id)
        LEFT JOIN users u ON u.id=m.user_id
        WHERE u.id IS NULL OR g.id IS NULL
           OR g.consumed_at IS DISTINCT FROM CASE WHEN u.kind='person' AND m.consumed_at IS NULL
                                                  THEN CURRENT_TIMESTAMP ELSE m.consumed_at END
           OR to_jsonb(m)-'consumed_at' <> to_jsonb(g)-'consumed_at'
    ) THEN RAISE EXCEPTION 'device reset mismatch'; END IF;
END $$;

ALTER TABLE sessions DROP COLUMN email;
ALTER TABLE tokens DROP COLUMN email;
ALTER TABLE users DROP COLUMN password_hash, DROP COLUMN account_state, DROP COLUMN suspended_from;

-- A joined view cannot be an automatic UPDATE target. The planner inlines
-- the one-row projection, including when the consumer filters by user ID.
CREATE VIEW account_standing AS
SELECT u.*, account_state(u.verified_at,u.waitlisted,u.suspended_at) AS account_state
FROM users u CROSS JOIN (VALUES (1)) AS readonly(dummy);

ALTER TABLE email_subscriptions DROP CONSTRAINT email_end_source,
    ADD CONSTRAINT email_end_source CHECK (ended_via IN ('user','admin','link','email_change'));
