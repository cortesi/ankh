SELECT has_table_privilege($1::text,'ankh_quiescence','SELECT')
    AND has_column_privilege($1,'ankh_quiescence','id','UPDATE')
    AND NOT has_any_column_privilege($1,'ankh_quiescence','INSERT')
    AND NOT has_table_privilege($1,'ankh_quiescence','DELETE,TRUNCATE')
    AND NOT EXISTS (
        SELECT FROM pg_attribute a
        WHERE a.attrelid='ankh_quiescence'::regclass AND a.attnum>0 AND NOT a.attisdropped
          AND a.attname<>'id'
          AND has_column_privilege($1,a.attrelid,a.attname,'UPDATE')
    )
    AND has_table_privilege($1,'ankh_writers','SELECT')
    AND has_table_privilege($1,'ankh_writers','DELETE')
    AND has_column_privilege($1,'ankh_writers','writer','INSERT')
    AND has_column_privilege($1,'ankh_writers','acknowledged','UPDATE')
    AND NOT has_column_privilege($1,'ankh_writers','writer','UPDATE')
    AND NOT has_column_privilege($1,'ankh_writers','acknowledged','INSERT')
    AND NOT has_table_privilege($1,'ankh_writers','TRUNCATE')
