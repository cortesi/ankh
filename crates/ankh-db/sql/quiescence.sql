CREATE TABLE ankh_quiescence (
    id integer PRIMARY KEY CHECK (id=1),
    generation bigint NOT NULL CHECK (generation>=0),
    paused boolean NOT NULL,
    operation uuid,
    prior_worker_pause boolean,
    CHECK ((generation=0) = (operation IS NULL)),
    CHECK (paused = (prior_worker_pause IS NOT NULL))
);
INSERT INTO ankh_quiescence VALUES (1,0,false,NULL,NULL);

-- Membership has no TTL. A disconnected process can still own external work.
CREATE TABLE ankh_writers (
    writer uuid PRIMARY KEY,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    acknowledged bigint CHECK (acknowledged>0)
);
