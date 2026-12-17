-- Deterministic identifiers and large ties at the page boundary.
INSERT INTO namespaces(id,name,kind)
SELECT md5('ns'||i)::uuid, 'user-'||i, 'user' FROM generate_series(1,30000) i
UNION ALL
SELECT md5('team'||i)::uuid, 'team-'||i, 'org' FROM generate_series(1,5000) i;

INSERT INTO users(id,email,namespace_id,password_hash,created_at,account_state,verified_at,suspended_at,suspended_from)
SELECT md5('user'||i)::uuid, 'user-'||i||'@example.test', md5('ns'||i)::uuid,
       '$argon2id$v=19$m=19456,t=2,p=1$zwPRMD5DcJmegppRU2PfhQ$Xhy4t6yewpN0Kcs1Rg6cpQ+WkJwcj+xFcew1n5ximxA',
       timestamptz '2026-01-01 00:00Z' + (i/2000)*interval '1 day',
       CASE WHEN i%100=3 THEN 'suspended' WHEN i%25=2 THEN 'verified_waitlisted'
            WHEN i%10=0 THEN 'unverified' ELSE 'active' END,
       CASE WHEN i%10<>0 THEN now() END,
       CASE WHEN i%100=3 THEN now() END,
       CASE WHEN i%100=3 THEN 'active' END
FROM generate_series(1,30000) i;

INSERT INTO organizations(id,namespace_id,created_by,created_at)
SELECT md5('org'||i)::uuid,md5('team'||i)::uuid,md5('user'||i)::uuid,
       timestamptz '2026-01-01 00:00Z'+(i/250)*interval '1 day'
FROM generate_series(1,5000) i;
INSERT INTO org_members(org_id,user_id,role) SELECT id,created_by,'owner' FROM organizations;

INSERT INTO sessions(id,token_hash,email,created_at,expires_at,revoked_at)
SELECT md5('session'||i)::uuid,repeat(md5('web'||i),2),
       'user-'||CASE WHEN i>90000 THEN 1 ELSE 1+(i-1)%30000 END||'@example.test',
       timestamptz '2026-01-01 00:00Z'+
           CASE WHEN i>90000 THEN ((i-90001)/64)*6 ELSE i/2000 END*interval '1 day',
       now()+CASE WHEN i%11=0 THEN -1 ELSE 7 END*interval '1 day',
       CASE WHEN i%5=0 THEN now() END
FROM generate_series(1,90512) i;

INSERT INTO device_sessions(id,user_id,token_hash,device_name,platform,expires_at)
SELECT md5('device'||i)::uuid,md5('user'||i)::uuid,repeat(md5('device'||i),2),
       'Laptop','linux',now()+interval '90 days' FROM generate_series(1,10000) i;
