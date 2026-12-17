-- Frozen Ankh 2 column names. The test password is "rehearsal".
INSERT INTO namespaces (name, kind)
SELECT name, 'user' FROM unnest(ARRAY['active','released','unverified','waiting','pending',
    'suspended','suspended-waiting','suspended-pending','suspended-unverified','operator']) name;
WITH accounts AS (
    SELECT id, name, name LIKE 'suspended%' AS suspended,
        CASE name
            WHEN 'unverified' THEN 'unverified'
            WHEN 'suspended-unverified' THEN 'unverified'
            WHEN 'pending' THEN 'unverified_waitlisted'
            WHEN 'suspended-pending' THEN 'unverified_waitlisted'
            WHEN 'waiting' THEN 'verified_waitlisted'
            WHEN 'suspended-waiting' THEN 'verified_waitlisted'
            WHEN 'released' THEN 'verified_waitlisted'
            ELSE 'active'
        END AS standing
    FROM namespaces WHERE kind = 'user'
)
INSERT INTO users (email, namespace_id, password_hash, account_state, verified_at, suspended_at, suspended_from)
SELECT name || '@example.test', id,
       CASE WHEN name = 'operator' THEN '!'
            ELSE '$argon2id$v=19$m=8,t=1,p=1$dXBncmFkZS1maXh0dXJlIQ$Q1BmiCSqH8kJJPfiPBdLrCD/2aVv2d0ycdqZOmLQK8w' END,
       CASE WHEN suspended THEN 'suspended' ELSE standing END,
       CASE WHEN standing IN ('active','verified_waitlisted') THEN now() END,
       CASE WHEN suspended THEN now() END,
       CASE WHEN suspended THEN standing END
FROM accounts;
UPDATE users SET account_state = 'active' WHERE email = 'released@example.test';
INSERT INTO namespaces (name, kind) VALUES ('example','org');
INSERT INTO organizations (namespace_id, created_by)
SELECT namespaces.id, users.id FROM namespaces, users
WHERE namespaces.name = 'example' AND users.email = 'active@example.test';
INSERT INTO org_members (org_id, user_id, role) SELECT id, created_by, 'owner' FROM organizations;
INSERT INTO org_invites (token_hash, org_id, email, expires_at)
SELECT 'org-invite', id, 'invite@example.test', now() + interval '1 day' FROM organizations;
INSERT INTO invites (token_hash,email,expires_at) VALUES ('invite','invite@example.test',now()+interval '1 day');
INSERT INTO sysadmins (email,password_hash)
SELECT 'admin@example.test', password_hash FROM users WHERE email='active@example.test';
INSERT INTO sysadmin_tokens (sysadmin_id,token_hash,expires_at)
SELECT id,encode(sha256('admin-token'),'hex'),now()+interval '1 day' FROM sysadmins;
INSERT INTO channels (owner_namespace_id, name, created_by)
SELECT namespace_id,'channel',id FROM users WHERE email='active@example.test';

INSERT INTO sessions (token_hash,email,touched_at,expires_at,revoked_at)
SELECT encode(sha256(token::bytea),'hex'),'active@example.test',now()-interval '1 hour',
       now()+CASE token WHEN 'expired' THEN -1 ELSE 1 END*interval '1 day',
       CASE WHEN token='revoked' THEN now()-interval '2 hours' END
FROM unnest(ARRAY['valid','revoked','expired']) token;
INSERT INTO tokens (token_hash,email,kind,expires_at)
VALUES (encode(sha256('verify'),'hex'),'unverified@example.test','email_verification',now()+interval '1 day'),
       (encode(sha256('reset'),'hex'),'active@example.test','password_reset',now()+interval '1 day'),
       (encode(sha256('expired'),'hex'),'active@example.test','password_reset',now()-interval '1 day');

-- Fill all ten personal device slots. Also keep a prior revocation and an operator session.
INSERT INTO device_sessions (token_hash,user_id,device_name,platform,expires_at,revoked_at)
SELECT encode(sha256(token::bytea),'hex'),id,token,'ios',now()+interval '1 day',
       CASE WHEN token='revoked' THEN now()-interval '2 hours' END
FROM (SELECT unnest(ARRAY['valid','revoked','operator']) AS token
      UNION ALL SELECT 'phone-'||n FROM generate_series(2,10) n) devices
JOIN users ON email=CASE WHEN token='operator' THEN 'operator@example.test' ELSE 'active@example.test' END;
INSERT INTO device_auth_grants (user_id,code_hash,code_challenge,state,redirect_port,device_name,platform,expires_at,consumed_at)
SELECT id,encode(sha256((email||consumed)::bytea),'hex'),'challenge','state',4200,'phone','ios',
       now()+interval '1 day',CASE WHEN consumed THEN now()-interval '1 hour' END
FROM users CROSS JOIN unnest(ARRAY[false,true]) consumed
WHERE email IN ('active@example.test','operator@example.test');

INSERT INTO bug_reports (id,user_id,sender_label,kind,manifest,manifest_sha256,bundle_size)
SELECT gen_random_uuid(),id,'ios','bug','{}',encode(sha256('{}'),'hex'),1
FROM users WHERE email='active@example.test';
INSERT INTO bug_report_parts(report_id,position,part_id,media_type,size,sha256,blob_key)
SELECT id,0,'log','text/plain',1,encode(sha256('x'),'hex'),'legacy-log' FROM bug_reports;
