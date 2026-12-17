"""SQL shapes from admin/inspection.rs and pg/{user,session,org,device}.rs."""


# Column offsets identify the tuple that the API signs into its next cursor.
def lists(legacy):
    if legacy:
        users = """SELECT u.id,n.name,u.email,u.created_at,u.verified_at,u.account_state,
                   u.suspended_at,u.suspended_from
                   FROM users u JOIN namespaces n ON n.id=u.namespace_id"""
    else:
        users = """SELECT u.id,n.name,u.email,u.created_at,u.verified_at,u.account_state,
                   u.suspended_at,a.answer
                   FROM account_standing u JOIN namespaces n ON n.id=u.namespace_id
                   LEFT JOIN signup_answers a ON a.user_id=u.id AND a.question_key='interest'"""
    orgs = """SELECT o.id,o.namespace_id,n.name,o.display_name,o.created_at
              FROM organizations o JOIN namespaces n ON n.id=o.namespace_id"""
    sessions = """SELECT s.id,u.id,u.email,s.created_at,s.touched_at,s.expires_at,s.revoked_at
                  FROM sessions s JOIN users u ON """ + (
        "s.email=u.email" if legacy else "s.user_id=u.id"
    )
    devices = """SELECT s.id,u.id,u.email,s.device_name,s.platform,s.created_at,s.last_used_at,
                 s.expires_at,s.revoked_at FROM device_sessions s JOIN users u ON s.user_id=u.id"""
    # PostgreSQL folds the null email and state branches of the custom plan.
    return {
        "waitlist": (users, "u", "u.account_state='verified_waitlisted'", 3, "ASC"),
        "users": (users, "u", "true", 3, "DESC"),
        "organizations": (orgs, "o", "true", 4, "DESC"),
        "all_web": (sessions, "s", "true", 3, "DESC"),
        "web_heavy": (sessions, "s", "u.id=md5('user1')::uuid", 3, "DESC"),
        "web_typical": (sessions, "s", "u.id=md5('user4')::uuid", 3, "DESC"),
        "all_devices": (devices, "s", "true", 5, "DESC"),
    }


def writes(legacy):
    key, value = (
        ("email", "'user-1@example.test'")
        if legacy
        else ("user_id", "md5('user1')::uuid")
    )
    change = "account_state='active'" if legacy else "waitlisted=false"
    return {
        "insert_128_web": f"""INSERT INTO sessions({key},token_hash,expires_at)
              SELECT {value},repeat(md5('insert'||i),2),now()+interval '7 days'
              FROM generate_series(1,128) i""",
        "release_128": f"""UPDATE users SET {change} WHERE id IN
              (SELECT md5('user'||(i*25+2))::uuid FROM generate_series(0,127) i)""",
        "touch_device": DEVICE[-1] if legacy else DEVICE_NOW,
    }


# Bound token digests are supplied as representative generated constants here.
WEB = [
    "BEGIN",
    """DELETE FROM sessions WHERE token_hash=repeat(md5('web1'),2)
          AND expires_at<=current_timestamp""",
    """WITH updated AS (
        UPDATE sessions SET touched_at=current_timestamp
        WHERE token_hash=repeat(md5('web1'),2) AND expires_at>current_timestamp
          AND revoked_at IS NULL AND touched_at<current_timestamp-interval '900 seconds'
        RETURNING email,created_at,touched_at,expires_at)
        SELECT * FROM updated UNION ALL
        SELECT email,created_at,touched_at,expires_at FROM sessions
        WHERE token_hash=repeat(md5('web1'),2) AND expires_at>current_timestamp
          AND revoked_at IS NULL AND NOT EXISTS (SELECT 1 FROM updated)""",
    "COMMIT",
    """SELECT id,email,account_state,verified_at,suspended_at,suspended_from
       FROM users WHERE email='user-1@example.test'""",
]
WEB_NOW = """WITH valid AS (
    SELECT s.id,s.user_id,u.email,s.created_at,s.touched_at,s.expires_at,
           u.verified_at,u.waitlisted,u.suspended_at,
           900::bigint IS NOT NULL AND EXTRACT(EPOCH FROM clock_timestamp()-s.touched_at)>=900 AS refresh
    FROM sessions s JOIN users u ON u.id=s.user_id
    WHERE s.token_hash=repeat(md5('web1'),2) AND s.revoked_at IS NULL
      AND s.expires_at>clock_timestamp() AND u.suspended_at IS NULL
    ), touched AS (
    UPDATE sessions s SET touched_at=clock_timestamp() FROM valid v
    WHERE s.id=v.id AND v.refresh AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
    RETURNING s.id,s.touched_at)
    SELECT v.id,v.user_id,v.email,v.created_at,coalesce(t.touched_at,v.touched_at),v.expires_at,
           v.verified_at,v.waitlisted,v.suspended_at
    FROM valid v LEFT JOIN touched t USING(id) WHERE NOT v.refresh OR t.id IS NOT NULL"""

DEVICE = [
    """SELECT s.id,s.expires_at,s.revoked_at,u.account_state,u.verified_at,
              u.suspended_at,u.suspended_from
       FROM device_sessions s JOIN users u ON u.id=s.user_id
       WHERE s.token_hash=repeat(md5('device1'),2)""",
    """UPDATE device_sessions SET last_used_at=current_timestamp,
       expires_at=current_timestamp+interval '90 days'
       WHERE id=md5('device1')::uuid AND revoked_at IS NULL AND expires_at>current_timestamp
       RETURNING id,user_id,device_name,platform,created_at,last_used_at,expires_at,revoked_at""",
]
DEVICE_NOW = """UPDATE device_sessions d SET last_used_at=clock_timestamp(),
    expires_at=clock_timestamp()+interval '90 days'
    FROM users u WHERE d.token_hash=repeat(md5('device1'),2) AND d.user_id=u.id
      AND u.suspended_at IS NULL AND d.revoked_at IS NULL AND d.expires_at>clock_timestamp()
    RETURNING d.id,d.user_id,d.device_name,d.platform,d.created_at,d.last_used_at,d.expires_at,d.revoked_at"""
