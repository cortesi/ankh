-- Keep row contents in the disposable database. Report only the name of a changed table.
CREATE FUNCTION pg_temp.snapshot() RETURNS TABLE (name text, contents jsonb)
LANGUAGE plpgsql AS $$
DECLARE t text;
BEGIN
    FOR t IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' LOOP
        RETURN QUERY EXECUTE format(
            'SELECT %L::text, COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)), ''[]''::jsonb) FROM public.%I r', t, t);
    END LOOP;
END $$;
CREATE TEMP TABLE baseline AS SELECT * FROM pg_temp.snapshot();
