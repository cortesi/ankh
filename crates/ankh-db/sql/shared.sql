CREATE TABLE worker_control (
    id integer PRIMARY KEY CHECK (id=1),
    paused boolean NOT NULL
);
INSERT INTO worker_control VALUES (1,false);

CREATE TABLE signup_answers (
    user_id uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    question_key text NOT NULL CHECK (question_key <> ''),
    answer text NOT NULL CHECK (char_length(answer)>0),
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- Keep only opaque identifiers for closed accounts.
CREATE TABLE account_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id uuid NOT NULL,
    actor_id uuid,
    action text NOT NULL CHECK (action <> ''),
    user_id uuid,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX audit_user_time ON account_audit(user_id,created_at DESC);
CREATE INDEX audit_request ON account_audit(request_id);

ALTER TABLE invites DROP CONSTRAINT invites_pkey,
    ALTER COLUMN token_hash DROP NOT NULL,
    ADD UNIQUE(token_hash),
    ADD COLUMN id uuid PRIMARY KEY DEFAULT gen_random_uuid();
ALTER TABLE org_invites ALTER COLUMN token_hash DROP NOT NULL;
