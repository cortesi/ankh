WITH expected AS MATERIALIZED (
    SELECT u.id AS user_id, u.email AS address
    FROM users u WHERE NOT EXISTS (
        SELECT FROM email_subscriptions s WHERE s.user_id=u.id AND s.topic=$1
    )
), inserted AS (
    INSERT INTO email_subscriptions (user_id, topic, address, started_via)
    SELECT user_id, $1, address, 'default' FROM expected
    RETURNING user_id, address, topic, started_via, ended_at
)
SELECT NOT EXISTS (
    SELECT FROM expected e FULL JOIN inserted i USING (user_id)
    WHERE (e.user_id, e.address, $1::text, 'default'::text)
       IS DISTINCT FROM (i.user_id, i.address, i.topic, i.started_via)
       OR i.ended_at IS NOT NULL
)
