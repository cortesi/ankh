SELECT NOT EXISTS (
    SELECT FROM old_periods p FULL JOIN email_subscriptions s USING (id)
    WHERE (s.id,s.user_id,s.topic,s.address,s.started_at,s.ended_at,
           s.started_via,s.started_by,s.ended_via,s.ended_by)
       IS DISTINCT FROM
          (p.id,p.user_id,p.topic,p.address,p.started_at,p.ended_at,
           CASE p.join_source WHEN 'direct-request' THEN 'admin' ELSE 'user' END,p.join_actor,
           CASE p.leave_source WHEN 'settings' THEN 'user' WHEN 'admin-opt-out' THEN 'admin'
                               WHEN 'link' THEN 'link' END,p.leave_actor)
) AND NOT EXISTS (
    SELECT FROM old_attempts p FULL JOIN email_attempts a USING (id)
    WHERE to_jsonb(p) IS DISTINCT FROM to_jsonb(a)
) AND NOT EXISTS (
    SELECT FROM old_recipients p FULL JOIN email_recipients r USING (id)
    WHERE to_jsonb(p) IS DISTINCT FROM (to_jsonb(r) - 'account_id' - 'account_address')
       OR r.account_id IS NOT NULL OR r.account_address IS NOT NULL
)
