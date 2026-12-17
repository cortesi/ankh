SELECT EXISTS (SELECT FROM ankh_settings WHERE id=1)
AND (SELECT count(*)=4 FROM pg_constraint WHERE convalidated
    AND ((conrelid='users'::regclass AND conname='users_account_state_valid')
       OR (conrelid='namespaces'::regclass AND contype='c'
           AND (pg_get_constraintdef(oid) LIKE '%lower(name)%'
                OR pg_get_constraintdef(oid) LIKE '%char_length(name)%'
                OR pg_get_constraintdef(oid) LIKE '%[a-z0-9]%'))))
AND to_regclass('org_single_owner') IS NOT NULL
AND to_regclass('tokens_email_kind_idx') IS NOT NULL
AND EXISTS (SELECT FROM pg_constraint WHERE conrelid='users'::regclass
    AND contype='p' AND pg_get_constraintdef(oid)='PRIMARY KEY (email)')
AND (SELECT count(*)=2 FROM pg_constraint WHERE convalidated AND contype='f'
    AND conrelid IN ('sessions'::regclass,'tokens'::regclass)
    AND confrelid='users'::regclass AND confdeltype='c')
