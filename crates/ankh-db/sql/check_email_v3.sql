-- The caller holds the migration lock and has checked the product's topic keys.
DO $$
BEGIN
    IF EXISTS (SELECT FROM email_dispatch_control WHERE mode <> 'off')
       OR EXISTS (SELECT FROM email_releases WHERE state = 'draft')
       OR EXISTS (SELECT FROM email_recipients WHERE state IN ('pending','in-flight'))
       OR EXISTS (SELECT FROM email_attempts WHERE outcome = 'in-flight') THEN
        RAISE EXCEPTION 'turn sending off, discard drafts and drain delivery before upgrade';
    END IF;

    IF EXISTS (
        SELECT 1 FROM email_subscriptions s
        LEFT JOIN email_decisions d ON d.subscription_id = s.id
        GROUP BY s.id HAVING count(*) FILTER (WHERE subscribed) <> 1
            OR count(*) FILTER (WHERE NOT subscribed) <> (ended_at IS NOT NULL)::int
    ) THEN
        RAISE EXCEPTION 'each subscription requires one join and one leave only if ended';
    END IF;

    IF EXISTS (
        SELECT FROM (
            SELECT d.*, s.started_at, s.ended_at,
                row_number() OVER history AS expected,
                lag(d.recorded_at) OVER history AS previous_time,
                lag(d.subscription_id) OVER history AS previous_id,
                lag(s.ended_at) OVER history AS previous_end,
                lag(s.started_at) OVER history AS previous_start
            FROM email_decisions d JOIN email_subscriptions s ON s.id=d.subscription_id
            WINDOW history AS (PARTITION BY d.user_id,d.topic ORDER BY revision)
        ) h
        WHERE revision <> expected OR recorded_at < previous_time
            OR subscribed <> (revision % 2 = 1)
            OR (subscribed AND (source NOT IN ('settings','direct-request')
                OR started_at < previous_end OR recorded_at < started_at))
            OR (NOT subscribed AND (source NOT IN ('settings','admin-opt-out','link')
                OR previous_id IS DISTINCT FROM subscription_id OR recorded_at < ended_at))
            OR ((source IN ('direct-request','admin-opt-out')) <> (actor_id IS NOT NULL))
            OR (subscribed AND previous_id IS NOT NULL AND started_at <= previous_start)
    ) THEN
        RAISE EXCEPTION 'subscription decisions conflict with period order or source';
    END IF;
END $$;

CREATE TEMP TABLE old_periods ON COMMIT DROP AS
SELECT s.*, j.source AS join_source, j.actor_id AS join_actor,
       l.source AS leave_source, l.actor_id AS leave_actor
FROM email_subscriptions s
JOIN email_decisions j ON j.subscription_id = s.id AND j.subscribed
LEFT JOIN email_decisions l ON l.subscription_id = s.id AND NOT l.subscribed;

CREATE TEMP TABLE old_attempts ON COMMIT DROP AS
SELECT a.* FROM email_attempts a JOIN email_recipients r ON r.id=a.recipient_id
WHERE r.test_id IS NULL;
CREATE TEMP TABLE old_recipients ON COMMIT DROP AS
SELECT * FROM email_recipients WHERE test_id IS NULL;
