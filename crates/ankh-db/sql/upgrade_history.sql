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

-- Two closed periods followed by an active enrollment for the same account.
WITH periods AS (
    INSERT INTO email_subscriptions(user_id,topic,address,started_at,ended_at)
    SELECT id,'app-updates',email,now()-n*interval '2 days',
           CASE WHEN n>0 THEN now()-n*interval '2 days'+interval '1 day' END
    FROM users CROSS JOIN generate_series(0,2) n WHERE email='released@example.test'
    RETURNING *
), ordered AS (
    SELECT *,row_number() OVER (ORDER BY started_at) AS seq FROM periods
)
INSERT INTO email_decisions(user_id,topic,revision,subscription_id,subscribed,source,actor_id,recorded_at)
SELECT user_id,topic,revision,id,revision%2=1,source,
       CASE WHEN source<>'link' THEN (SELECT id FROM sysadmins LIMIT 1) END,
       CASE WHEN revision%2=1 THEN started_at ELSE ended_at END
FROM ordered JOIN (VALUES (1,'direct-request'),(2,'admin-opt-out'),(3,'direct-request'),
                          (4,'link'),(5,'direct-request')) AS events(revision,source)
ON seq=(revision+1)/2;
