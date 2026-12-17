-- Check effective privileges, including grants through PUBLIC or another role.
WITH policy (relation, writable) AS (
    VALUES
        ('email_topics', ARRAY['label','changed_at','changed_by','retired_at']),
        ('email_subscriptions', ARRAY['ended_at','ended_via','ended_by']),
        ('email_dispatch_control', ARRAY['mode','revision','actor_id','changed_at','next_claim_at']),
        ('email_releases', ARRAY['state','confirmed_by','confirmed_at','cancelled_by','cancelled_at']),
        ('email_recipients', ARRAY['state','reason']),
        ('email_attempts', ARRAY['outcome','provider_id','error_code','resolved_by','resolved_at',
                                 'evidence_ref','retry_requested','finished_at']),
        ('email_deleted_counts', ARRAY['total'])
)
SELECT NOT EXISTS (
    SELECT FROM policy p
    JOIN pg_attribute a ON a.attrelid = p.relation::regclass AND a.attnum > 0 AND NOT a.attisdropped
    WHERE NOT has_table_privilege($1, p.relation, 'SELECT')
       OR NOT has_table_privilege($1, p.relation, 'INSERT')
       OR has_table_privilege($1, p.relation, 'DELETE,TRUNCATE')
       OR has_column_privilege($1, p.relation, a.attname, 'UPDATE')
           <> (a.attname::text = ANY(p.writable))
)
