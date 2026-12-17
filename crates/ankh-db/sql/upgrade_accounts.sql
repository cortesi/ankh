-- One account for each state, plus an account released from the waitlist.
INSERT INTO namespaces (name, kind)
SELECT name, 'user' FROM unnest(ARRAY['active','released','unverified','waiting','pending','suspended']) name;
INSERT INTO users (email, namespace_id, password_hash, account_state, verified_at, suspended_at, suspended_from)
SELECT name || '@example.test', id, 'locked-' || name,
       CASE name WHEN 'waiting' THEN 'verified_waitlisted' WHEN 'pending' THEN 'unverified_waitlisted'
                 WHEN 'released' THEN 'verified_waitlisted' ELSE name END,
       CASE WHEN name NOT IN ('unverified','pending') THEN now() END,
       CASE WHEN name = 'suspended' THEN now() END,
       CASE WHEN name = 'suspended' THEN 'active' END
FROM namespaces WHERE kind = 'user';
UPDATE users SET account_state = 'active' WHERE email = 'released@example.test';
INSERT INTO namespaces (name, kind) VALUES ('example','org');
INSERT INTO organizations (namespace_id, created_by)
SELECT namespaces.id, users.id FROM namespaces, users
WHERE namespaces.name = 'example' AND users.email = 'active@example.test';
INSERT INTO org_members (org_id, user_id, role) SELECT id, created_by, 'owner' FROM organizations;
INSERT INTO org_invites (token_hash, org_id, email, expires_at)
SELECT 'org-invite', id, 'invite@example.test', now() + interval '1 day' FROM organizations;
INSERT INTO invites (token_hash,email,expires_at) VALUES ('invite','invite@example.test',now()+interval '1 day');
INSERT INTO sysadmins (email,password_hash) VALUES ('admin@example.test','locked');
INSERT INTO sysadmin_tokens (sysadmin_id,token_hash,expires_at)
SELECT id,'admin-token',now()+interval '1 day' FROM sysadmins;
INSERT INTO channels (owner_namespace_id, name, created_by)
SELECT namespace_id,'channel',id FROM users WHERE email='active@example.test';
