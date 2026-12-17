-- The migration timestamps the reset and the ledger in the same transaction.
UPDATE old_devices SET revoked_at=(SELECT applied_at FROM schema_migrations WHERE component='ankh' AND version=5)
WHERE id IN (SELECT id FROM reset_devices);
UPDATE old_grants SET consumed_at=(SELECT applied_at FROM schema_migrations WHERE component='ankh' AND version=5)
WHERE id IN (SELECT id FROM reset_grants);
SELECT pg_temp.expect_rows('device_sessions','TABLE old_devices');
SELECT pg_temp.expect_rows('device_auth_grants','TABLE old_grants');
SELECT pg_temp.expect_rows('invites','SELECT o.*,i.id FROM old_invites o LEFT JOIN invites i USING (token_hash)');

DO $$
BEGIN
    IF to_regclass('namespace_policy') IS NOT NULL THEN
        IF EXISTS (SELECT FROM schema_migrations WHERE component='restless' AND version=28) THEN
            PERFORM pg_temp.expect_rows('ingress_revisions','TABLE bumped_revisions');
            PERFORM pg_temp.expect_rows('ingress_grants', $q$
                SELECT g.*,1 AS terms_revision,
                    CASE g.tier WHEN 'pro' THEN 4950000 WHEN 'trial' THEN 100000 END AS units,
                    CASE g.tier WHEN 'pro' THEN 5 WHEN 'trial' THEN 1 END AS slots,
                    CASE g.tier WHEN 'pro' THEN 9000 WHEN 'trial' THEN 10000 END AS share_bps,
                    CASE g.tier WHEN 'pro' THEN 31 WHEN 'trial' THEN 14 END AS max_days,
                    CASE g.tier WHEN 'pro' THEN 540000 WHEN 'trial' THEN 0 END AS pixel_units,
                    p.id AS predecessor_id
                FROM old_ingress_grants g LEFT JOIN old_ingress_grants p
                    ON g.tier='pro' AND p.tier='trial' AND p.namespace_id=g.namespace_id
                    AND p.ends_at=g.starts_at
            $q$);
        END IF;
        DROP TABLE old_ingress_grants,bumped_revisions;
        -- The only user with personal devices owns one organization. Both
        -- destinations must receive the same complete set, once each.
        IF (SELECT count(*) FROM edge_outbox) <> 2 OR (SELECT count(*) FROM worker_jobs) <> 2
           OR (SELECT count(DISTINCT e.namespace_id)
               FROM edge_outbox e JOIN worker_jobs j ON j.target=e.id
               JOIN namespaces n ON n.id=e.namespace_id JOIN users u ON u.id=e.user_id
               WHERE n.name IN ('active','example') AND u.email='active@example.test'
                 AND e.operation='sessions' AND j.kind='edge' AND j.state='queued'
                 AND e.session_ids=ARRAY(SELECT id FROM reset_devices ORDER BY id)) <> 2 THEN
            RAISE EXCEPTION 'incorrect device eviction set';
        END IF;
    ELSIF EXISTS (SELECT FROM worker_jobs) THEN
        RAISE EXCEPTION 'unexpected migration jobs';
    END IF;
END $$;
DROP TABLE old_devices,old_grants,old_invites,reset_devices,reset_grants;
DROP FUNCTION pg_temp.expect_rows(text,text);
