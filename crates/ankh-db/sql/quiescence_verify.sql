SELECT EXISTS (
    SELECT FROM ankh_quiescence q JOIN worker_control w ON w.id=q.id
    WHERE q.id=1 AND q.generation>=0 AND (NOT q.paused OR w.paused)
      AND (q.generation=0)=(q.operation IS NULL)
      AND q.paused=(q.prior_worker_pause IS NOT NULL)
) AND NOT EXISTS (
    SELECT FROM ankh_writers w CROSS JOIN ankh_quiescence q
    WHERE w.acknowledged>q.generation OR w.writer IS NULL OR w.registered_at IS NULL
) AND EXISTS (
    SELECT FROM pg_index WHERE indrelid='ankh_writers'::regclass AND indisprimary AND indisvalid
) AND EXISTS (
    SELECT FROM pg_index WHERE indrelid='ankh_quiescence'::regclass AND indisprimary AND indisvalid
)
