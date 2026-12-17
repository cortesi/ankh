ALTER TABLE email_subscriptions
    ADD COLUMN started_via text,
    ADD COLUMN started_by uuid,
    ADD COLUMN ended_via text,
    ADD COLUMN ended_by uuid;

UPDATE email_subscriptions s SET
    started_via = CASE d.source WHEN 'settings' THEN 'user' ELSE 'admin' END,
    started_by = d.actor_id
FROM email_decisions d
WHERE d.subscription_id = s.id AND d.subscribed;

UPDATE email_subscriptions s SET
    ended_via = CASE d.source WHEN 'settings' THEN 'user'
                WHEN 'admin-opt-out' THEN 'admin' ELSE 'link' END,
    ended_by = d.actor_id
FROM email_decisions d
WHERE d.subscription_id = s.id AND NOT d.subscribed;

ALTER TABLE email_subscriptions
    ALTER COLUMN started_via SET NOT NULL,
    ADD CONSTRAINT email_subscriptions_topic_fk FOREIGN KEY (topic) REFERENCES email_topics(key) ON DELETE RESTRICT,
    ADD CONSTRAINT email_optional_topic CHECK (topic <> 'users'),
    ADD CONSTRAINT email_start_source CHECK (started_via IN ('user', 'admin', 'default')),
    ADD CONSTRAINT email_start_actor CHECK ((started_via = 'admin') = (started_by IS NOT NULL)),
    ADD CONSTRAINT email_end_time CHECK ((ended_at IS NULL) = (ended_via IS NULL)),
    ADD CONSTRAINT email_end_source CHECK (ended_via IN ('user', 'admin', 'link')),
    ADD CONSTRAINT email_end_actor CHECK ((ended_via IS NOT DISTINCT FROM 'admin') = (ended_by IS NOT NULL));
ALTER TABLE email_releases ADD CONSTRAINT email_releases_topic_fk FOREIGN KEY (topic) REFERENCES email_topics(key) ON DELETE RESTRICT;

DELETE FROM email_recipients WHERE test_id IS NOT NULL;
ALTER TABLE email_recipients
    ALTER COLUMN subscription_id DROP NOT NULL,
    ADD COLUMN account_id uuid REFERENCES users(id) ON DELETE CASCADE,
    ADD COLUMN account_address text,
    ADD CONSTRAINT email_recipient_target CHECK (
        (topic <> 'users' AND test_id IS NULL AND subscription_id IS NOT NULL
         AND account_id IS NULL AND account_address IS NULL)
        OR (subscription_id IS NULL AND account_id IS NOT NULL
            AND account_address IS NOT NULL AND btrim(account_address) <> ''
            AND (topic = 'users' OR test_id IS NOT NULL))
    );
CREATE INDEX email_recipient_account ON email_recipients(account_id)
    WHERE account_id IS NOT NULL;
CREATE UNIQUE INDEX email_release_account
    ON email_recipients(release_id, account_id)
    WHERE test_id IS NULL AND account_id IS NOT NULL;
ALTER TABLE email_attempts ALTER COLUMN unsubscribe_digest DROP NOT NULL;
