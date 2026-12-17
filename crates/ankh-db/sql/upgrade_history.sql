INSERT INTO email_subscriptions (user_id, topic, address)
SELECT id, 'app-updates', email FROM users WHERE email='active@example.test';
INSERT INTO email_decisions (user_id, topic, revision, subscription_id, subscribed, source, consent_version, consent_text)
SELECT user_id, topic, revision, id, revision = 1, 'settings', '1', 'Send updates'
FROM email_subscriptions CROSS JOIN generate_series(1,2) revision;
INSERT INTO email_releases (topic,release_key,subject,markdown,text_template,html_template,sender,audience_size,
                            state,created_by,confirmed_by,confirmed_at)
SELECT 'app-updates', key, 'subject', 'body', 'text', 'html', 'sender@example.test', 1, 'confirmed', id, id, now()
FROM sysadmins CROSS JOIN unnest(ARRAY['one','two']) key;
INSERT INTO email_recipients (release_id,topic,subscription_id,state)
SELECT r.id,r.topic,s.id,'accepted' FROM email_releases r JOIN email_subscriptions s USING (topic);
INSERT INTO email_recipients (release_id,topic,subscription_id,state,test_id)
SELECT r.id,r.topic,s.id,'accepted',gen_random_uuid() FROM email_releases r JOIN email_subscriptions s USING (topic);
INSERT INTO email_attempts (recipient_id, attempt_no, unsubscribe_digest, actor_id, deadline, outcome, provider_id, finished_at)
SELECT r.id, 1, sha256(uuid_send(r.id)), a.id, now()+interval '1 minute', 'accepted', 'example', now()
FROM email_recipients r CROSS JOIN sysadmins a;
UPDATE email_subscriptions SET ended_at=now();
