INSERT INTO email_topics(key,label) VALUES ('updates','Updates');
UPDATE email_topics SET label='Edited' WHERE key='app-updates';
INSERT INTO email_subscriptions (user_id, topic, address, started_via)
SELECT id, 'updates', email, 'user' FROM users WHERE email='active@example.test';
INSERT INTO email_releases (topic,release_key,subject,markdown,text_template,html_template,sender,audience_size,
                            state,created_by,confirmed_by,confirmed_at)
SELECT 'updates', key, 'subject', 'body', 'text', 'html', 'sender@example.test', 1, 'confirmed', id, id, now()
FROM sysadmins CROSS JOIN unnest(ARRAY['one','two']) key;
INSERT INTO email_recipients (release_id,topic,subscription_id,state)
SELECT r.id,r.topic,s.id,'accepted' FROM email_releases r JOIN email_subscriptions s USING (topic) WHERE r.topic='updates';
INSERT INTO email_attempts (recipient_id, attempt_no, unsubscribe_digest, actor_id, deadline, outcome, provider_id, finished_at)
SELECT r.id, 1, sha256(uuid_send(r.id)), a.id, now()+interval '1 minute', 'accepted', 'example', now()
FROM email_recipients r CROSS JOIN sysadmins a WHERE r.topic='updates';
INSERT INTO email_recipients (release_id,topic,account_id,account_address,state,test_id)
SELECT r.id,r.topic,u.id,u.email,'accepted',gen_random_uuid()
FROM email_releases r CROSS JOIN users u WHERE u.email='active@example.test' AND r.topic='updates';
INSERT INTO email_attempts (recipient_id, attempt_no, actor_id, deadline, outcome, provider_id, finished_at)
SELECT r.id, 1, a.id, now()+interval '1 minute', 'accepted', 'marked', now()
FROM email_recipients r CROSS JOIN sysadmins a WHERE r.test_id IS NOT NULL;
UPDATE email_subscriptions SET ended_at=now(), ended_via='link' WHERE topic='updates';

-- These rows must survive the next migration, even though legacy devices and reports did not.
INSERT INTO device_sessions (user_id,token_hash,device_name,platform,expires_at)
SELECT id,encode(sha256('new-device'),'hex'),'phone','ios',now()+interval '1 day'
FROM users WHERE email='active@example.test';
INSERT INTO bug_reports (id,user_id,sender_label,kind,manifest,manifest_sha256,bundle_size)
SELECT gen_random_uuid(),id,'ios','bug','{}',encode(sha256('{}'),'hex'),1
FROM users WHERE email='active@example.test';
INSERT INTO bug_report_parts(report_id,position,part_id,media_type,size,sha256,content)
SELECT id,0,'log','text/plain',1,encode(sha256('x'),'hex'),'x' FROM bug_reports;
