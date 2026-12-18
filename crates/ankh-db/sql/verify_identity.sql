SELECT EXISTS (SELECT FROM worker_control WHERE id=1)
    AND EXISTS (SELECT FROM ankh_settings WHERE id=1)
    AND to_regclass('account_standing') IS NOT NULL
    AND to_regclass('account_audit') IS NOT NULL
    AND to_regclass('external_identities') IS NOT NULL
    AND to_regclass('signup_answers') IS NOT NULL
    AND to_regclass('worker_jobs') IS NOT NULL
    AND to_regclass('org_single_owner') IS NOT NULL
    AND (SELECT count(*)=2 FROM pg_constraint WHERE convalidated AND contype='p'
        AND conrelid IN ('users'::regclass,'sessions'::regclass)
        AND pg_get_constraintdef(oid)='PRIMARY KEY (id)')
    AND (SELECT count(*)=3 FROM pg_constraint WHERE convalidated AND contype='f'
        AND conrelid IN ('sessions'::regclass,'tokens'::regclass,'password_credentials'::regclass)
        AND confrelid='users'::regclass AND confdeltype='c')
    AND (SELECT count(*)=3 FROM provider_controls WHERE provider IN ('google','github','password'))
    AND EXISTS (SELECT FROM pg_constraint
        WHERE conrelid='external_identities'::regclass AND convalidated
          AND pg_get_constraintdef(oid)='UNIQUE (user_id, authority)')
    AND (SELECT count(DISTINCT conrelid)=6 FROM pg_constraint
        WHERE convalidated AND contype='f' AND confrelid='users'::regclass AND confdeltype='c'
          AND conrelid IN ('provider_flows'::regclass,'provider_invitations'::regclass,
            'recovery_codes'::regclass,'recovery_tickets'::regclass,
            'pending_recovery_codes'::regclass,'recovery_attempts'::regclass))
