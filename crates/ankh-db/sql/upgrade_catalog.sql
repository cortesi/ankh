-- Compare definitions, including the runtime grants. Ignore object IDs,
-- physical column positions and the ledger timestamps.
SELECT indexdef FROM pg_indexes WHERE schemaname='public'
UNION ALL SELECT conrelid::regclass::text || pg_get_constraintdef(oid)
    FROM pg_constraint WHERE connamespace='public'::regnamespace
UNION ALL SELECT pg_get_triggerdef(oid) FROM pg_trigger
    WHERE NOT tgisinternal AND tgrelid IN (SELECT oid FROM pg_class WHERE relnamespace='public'::regnamespace)
UNION ALL SELECT viewname || definition FROM pg_views WHERE schemaname='public'
UNION ALL SELECT concat_ws(' ',c.relname,c.relacl,a.attname,a.attnotnull,a.attacl,
                           format_type(a.atttypid,a.atttypmod),pg_get_expr(d.adbin,d.adrelid))
    FROM pg_class c JOIN pg_attribute a ON a.attrelid=c.oid
    LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
    WHERE c.relnamespace='public'::regnamespace AND c.relkind IN ('r','v')
      AND a.attnum>0 AND NOT a.attisdropped
UNION ALL SELECT component || version || checksum FROM schema_migrations
ORDER BY 1
