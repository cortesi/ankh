-- Project only tables whose shape or data changes. Compare all other legacy
-- rows as captured, including settings, membership, grants and mail outcomes.
CREATE OR REPLACE FUNCTION pg_temp.expect_rows(relation text, projection text)
RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM baseline WHERE name = relation;
    EXECUTE format(
        'INSERT INTO baseline SELECT %L, coalesce(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)), ''[]''::jsonb)
         FROM (%s) r', relation, projection);
END $$;

SELECT pg_temp.expect_rows('password_credentials', $q$
    SELECT id AS user_id,password_hash,NULL::timestamptz AS changed_at FROM users WHERE password_hash <> '!'
$q$);
SELECT pg_temp.expect_rows('users', $q$
    SELECT id,email,namespace_id,created_at,verified_at,suspended_at,
           coalesce(suspended_from,account_state) LIKE '%waitlisted' AS waitlisted,
           CASE WHEN password_hash='!' THEN 'operator_test' ELSE 'person' END AS kind,
           1 AS credential_revision,1 AS address_revision
    FROM users
$q$);
SELECT pg_temp.expect_rows('sessions', $q$
    SELECT s.id,s.token_hash,s.created_at,s.touched_at,s.expires_at,s.revoked_at,u.id AS user_id,
           NULL AS issuance_method,NULL AS authenticated_at,NULL AS authenticated_revision
    FROM sessions s JOIN users u USING (email)
$q$);
SELECT pg_temp.expect_rows('tokens', $q$
    SELECT t.token_hash,t.kind,t.created_at,t.expires_at,u.id AS user_id,1 AS address_revision,
           CASE WHEN t.kind='password_reset' THEN 1 END AS credential_revision,NULL AS destination
    FROM tokens t JOIN users u USING (email)
$q$);
SELECT pg_temp.expect_rows('namespaces', 'SELECT id,name,kind,status,created_at FROM namespaces');
SELECT pg_temp.expect_rows('external_identities', 'SELECT 1 WHERE false');
SELECT pg_temp.expect_rows('bug_reports', 'SELECT 1 WHERE false');
SELECT pg_temp.expect_rows('bug_report_parts', 'SELECT 1 WHERE false');

-- Record exact IDs before migration. Earlier revocations and operator access
-- have to survive with their original timestamps.
CREATE TEMP TABLE old_devices AS
    SELECT d.*,NULL::text AS issuance_method FROM device_sessions d;
CREATE TEMP TABLE old_grants AS TABLE device_auth_grants;
CREATE TEMP TABLE old_invites AS TABLE invites;
CREATE TEMP TABLE reset_devices AS
    SELECT d.user_id,d.id FROM device_sessions d JOIN users u ON u.id=d.user_id
    WHERE u.password_hash <> '!' AND d.revoked_at IS NULL;
CREATE TEMP TABLE reset_grants AS
    SELECT g.id FROM device_auth_grants g JOIN users u ON u.id=g.user_id
    WHERE u.password_hash <> '!' AND g.consumed_at IS NULL;

DO $$
BEGIN
    IF to_regclass('signup_notes') IS NOT NULL THEN
        CREATE TEMP TABLE old_ingress_grants AS TABLE ingress_grants;
        CREATE TEMP TABLE bumped_revisions AS
            SELECT n.id AS namespace_id,coalesce(r.revision,0)+1 AS revision
            FROM namespaces n LEFT JOIN ingress_revisions r ON r.namespace_id=n.id;
        PERFORM pg_temp.expect_rows('namespace_policy',
            'SELECT id AS namespace_id,tier,limits_override,gen FROM namespaces');
        PERFORM pg_temp.expect_rows('signup_answers',
            'SELECT user_id,''listen_to'' AS question_key,note AS answer,updated_at FROM signup_notes');
        DELETE FROM baseline WHERE name='signup_notes';
    END IF;
    IF to_regclass('email_decisions') IS NOT NULL THEN
        -- Version 3 only preserves delivery to actual subscribers.
        PERFORM pg_temp.expect_rows('email_attempts',
            'SELECT a.* FROM email_attempts a JOIN email_recipients r ON r.id=a.recipient_id
             WHERE r.test_id IS NULL');
        PERFORM pg_temp.expect_rows('email_recipients',
            'SELECT r.*,NULL AS account_id,NULL AS account_address
             FROM email_recipients r WHERE test_id IS NULL');
        -- The Rust catalog check covers rejoined memberships and new defaults.
        DELETE FROM baseline WHERE name IN ('email_subscriptions','email_decisions');
    END IF;
END $$;
DELETE FROM baseline WHERE name IN ('ankh_schema_version','pinpoint_schema_version','schema_version');
