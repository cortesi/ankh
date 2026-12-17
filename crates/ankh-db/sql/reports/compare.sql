-- Parse both schemas on this Postgres version. Force qualified names
-- when deparsing and normalize only the generated reference schema.
WITH relations AS (
    SELECT c.*, n.nspname AS schema_name
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname IN ('public', $1::text)
      AND c.relname IN ('pinpoint_schema_version','bug_reports','bug_report_parts')
), objects AS (
    SELECT schema_name, relname, 'relation' AS kind,
           ROW(relkind, relpersistence, relrowsecurity, relforcerowsecurity,
               relispartition, relreplident, reloptions)::text AS definition
    FROM relations
    UNION ALL
    SELECT schema_name, relname, 'column',
           ROW(a.attnum,a.attname,a.atttypid,a.atttypmod,a.attnotnull,
               a.attcollation,a.attidentity,a.attgenerated,
               pg_get_expr(d.adbin,d.adrelid))::text
    FROM relations r JOIN pg_attribute a ON a.attrelid=r.oid
    LEFT JOIN pg_attrdef d ON d.adrelid=a.attrelid AND d.adnum=a.attnum
    WHERE a.attnum>0
    UNION ALL
    SELECT schema_name, relname, 'constraint',
           ROW(c.conname,c.convalidated,pg_get_constraintdef(c.oid))::text
    FROM relations r JOIN pg_constraint c ON c.conrelid=r.oid
    UNION ALL
    SELECT schema_name, relname, 'index',
           ROW(i.indisvalid,i.indisready,pg_get_indexdef(i.indexrelid))::text
    FROM relations r JOIN pg_index i ON i.indrelid=r.oid
    UNION ALL
    SELECT schema_name, relname, 'trigger', pg_get_triggerdef(t.oid)
    FROM relations r JOIN pg_trigger t ON t.tgrelid=r.oid WHERE NOT t.tgisinternal
    UNION ALL
    SELECT schema_name, relname, 'rule', pg_get_ruledef(w.oid)
    FROM relations r JOIN pg_rewrite w ON w.ev_class=r.oid
    UNION ALL
    SELECT schema_name, relname, 'policy', p.polname::text
    FROM relations r JOIN pg_policy p ON p.polrelid=r.oid
), compared AS (
    SELECT relname, kind,
           CASE WHEN schema_name='public' THEN definition
                ELSE replace(definition,$1::text || '.', 'public.') END AS normalized,
           CASE WHEN schema_name='public' THEN 1 ELSE -1 END AS difference
    FROM objects
)
SELECT NOT EXISTS (
    SELECT 1 FROM compared GROUP BY relname,kind,normalized HAVING sum(difference)<>0
)
