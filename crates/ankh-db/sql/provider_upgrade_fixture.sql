-- A populated version 5 database already has live devices and linked identities.
INSERT INTO namespaces(name,kind) VALUES ('ben','user');
INSERT INTO users(email,namespace_id,verified_at)
SELECT 'ben@example.test',id,now() FROM namespaces;
INSERT INTO password_credentials(user_id,password_hash) SELECT id,'preserve' FROM users;
INSERT INTO sessions(user_id,token_hash,expires_at) SELECT id,'session',now()+interval '1 day' FROM users;
INSERT INTO device_sessions(user_id,token_hash,device_name,platform,expires_at)
SELECT id,'dev','desktop','macos',now()+interval '1 day' FROM users;
INSERT INTO device_auth_grants(user_id,code_hash,code_challenge,state,redirect_port,device_name,platform,expires_at)
SELECT id,'grant','pkce','state',1234,'desktop','macos',now()+interval '1 day' FROM users;
INSERT INTO email_topics(key,label) VALUES('updates','Updates');
INSERT INTO email_subscriptions(user_id,topic,address,started_via)
SELECT id,'updates',email,'user' FROM users;
INSERT INTO external_identities(user_id,authority,subject)
SELECT id,'example',s FROM users CROSS JOIN unnest(ARRAY['first','second']) s;
