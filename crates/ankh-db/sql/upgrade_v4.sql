-- The operator has edited a label and disabled delivery. A subscriber has left.
INSERT INTO email_dispatch_control (mode,revision,actor_id) SELECT 'off',7,id FROM sysadmins;
INSERT INTO email_topics(key,label,changed_by) SELECT 'app-updates','Edited label',id FROM sysadmins;
INSERT INTO email_subscriptions(user_id,topic,address,started_via,ended_via,ended_at)
SELECT id,'app-updates',email,'user','link',now() FROM users WHERE email='active@example.test';
INSERT INTO email_releases(topic,release_key,subject,markdown,text_template,html_template,sender,audience_size,
                           state,created_by,confirmed_by,confirmed_at)
SELECT 'app-updates','original','subject','body','text','html','sender@example.test',1,'confirmed',id,id,now()
FROM sysadmins;
INSERT INTO email_recipients(release_id,topic,subscription_id,state)
SELECT r.id,r.topic,s.id,'accepted' FROM email_releases r JOIN email_subscriptions s USING (topic);
INSERT INTO email_attempts(recipient_id,attempt_no,unsubscribe_digest,actor_id,deadline,outcome,provider_id,finished_at)
SELECT r.id,1,sha256(uuid_send(r.id)),a.id,now()+interval '1 minute','accepted','original',now()
FROM email_recipients r CROSS JOIN sysadmins a;
