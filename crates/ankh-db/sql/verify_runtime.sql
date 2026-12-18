-- Table-level checks alone miss column grants through PUBLIC or another role.
SELECT NOT has_schema_privilege($1::text,'public','CREATE')
    AND NOT has_any_column_privilege($1,'schema_migrations','INSERT,UPDATE')
    AND NOT has_table_privilege($1,'schema_migrations','DELETE,TRUNCATE')
    AND NOT has_any_column_privilege($1,'account_audit','UPDATE')
    AND NOT has_table_privilege($1,'account_audit','DELETE,TRUNCATE')
    AND NOT has_any_column_privilege($1,'sysadmins','INSERT')
    AND NOT has_table_privilege($1,'sysadmins','DELETE,TRUNCATE')
    AND NOT EXISTS (
        SELECT FROM pg_attribute a
        WHERE a.attrelid='sysadmins'::regclass AND a.attnum>0 AND NOT a.attisdropped
          AND a.attname<>'last_login_at'
          AND has_column_privilege($1,a.attrelid,a.attname,'UPDATE')
    )
    AND NOT has_any_column_privilege($1,'worker_control','INSERT')
    AND NOT has_table_privilege($1,'worker_control','DELETE,TRUNCATE')
    AND NOT has_column_privilege($1,'worker_control','paused','UPDATE')
    AND has_column_privilege($1,'worker_control','id','UPDATE')
    AND has_column_privilege($1,'sysadmins','last_login_at','UPDATE')
    AND has_table_privilege($1,'sysadmin_tokens','INSERT')
    AND has_table_privilege($1,'provider_controls','SELECT')
    AND has_table_privilege($1,'provider_controls','UPDATE')
    AND NOT has_any_column_privilege($1,'provider_controls','INSERT')
    AND NOT has_table_privilege($1,'provider_controls','DELETE,TRUNCATE')
    AND NOT EXISTS (
        SELECT FROM unnest(ARRAY['provider_flows','provider_invitations','recovery_codes',
            'recovery_tickets','pending_recovery_codes','recovery_attempts']) AS t(name)
        WHERE NOT has_table_privilege($1,t.name,'SELECT')
            OR NOT has_table_privilege($1,t.name,'INSERT')
            OR NOT has_table_privilege($1,t.name,'UPDATE')
            OR NOT has_table_privilege($1,t.name,'DELETE')
            OR has_table_privilege($1,t.name,'TRUNCATE')
            OR has_any_column_privilege('public',t.name,'SELECT')
    )
