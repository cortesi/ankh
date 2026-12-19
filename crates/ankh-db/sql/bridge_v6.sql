-- Legacy workers must never claim provider mail. Once a provider has
-- been activated the operator must repair forward on a capable image.
SELECT (SELECT count(*)=3 FROM provider_controls
        WHERE NOT (sign_in OR link OR signup OR removal))
    AND NOT EXISTS (SELECT FROM provider_invitations)
    AND NOT EXISTS (SELECT FROM provider_flows)
    AND NOT EXISTS (SELECT FROM recovery_codes)
    AND NOT EXISTS (SELECT FROM worker_jobs WHERE kind IN
        ('provider_verify','provider_existing','security_notice'))
