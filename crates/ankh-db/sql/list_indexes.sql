-- The projection inlines the immutable account_state function.
CREATE INDEX users_verified_waitlist_page ON users(created_at,id)
    WHERE account_state(verified_at,waitlisted,suspended_at)='verified_waitlisted';
CREATE INDEX users_page ON users(created_at,id);
CREATE INDEX organizations_page ON organizations(created_at,id);
CREATE INDEX sessions_page ON sessions(created_at,id);

-- Keep filtered pages in order even when one user's sessions span many dates.
CREATE INDEX sessions_user_page ON sessions(user_id,created_at,id);
DROP INDEX sessions_user_id_idx;
