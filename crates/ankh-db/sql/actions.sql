CREATE TABLE pending_actions (
    request uuid PRIMARY KEY,
    product_origin text NOT NULL,
    binding_digest text NOT NULL,
    destination text NOT NULL CHECK (destination IN ('/authorize-device','/accept-org-invite')),
    expires_at timestamptz NOT NULL DEFAULT (clock_timestamp() + interval '15 minutes'),
    consumed_at timestamptz,
    invite_digest text,
    code_challenge text,
    redirect_port integer CHECK (redirect_port BETWEEN 1 AND 65535),
    client_state text,
    device_name text,
    platform text,
    CHECK (
        (destination = '/accept-org-invite' AND invite_digest IS NOT NULL
         AND num_nonnulls(code_challenge, redirect_port, client_state, device_name, platform) = 0)
        OR
        (destination = '/authorize-device' AND invite_digest IS NULL
         AND num_nonnulls(code_challenge, redirect_port, client_state, device_name, platform) = 5)
    )
);
CREATE INDEX pending_actions_expiry ON pending_actions(expires_at);
-- Reopening a native attempt can neither rotate its browser binding nor
-- revive it after approval or cancellation. Invitations have NULL keys.
CREATE UNIQUE INDEX pending_device_attempt
    ON pending_actions(product_origin,code_challenge,client_state);
