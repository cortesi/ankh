//! New-password policy. Existing credentials remain valid at sign-in.

use ankh_constants::MIN_PASSWORD_LEN;

/// Common long passwords and keyboard sequences, compared case-insensitively.
const COMMON: &[&str] = &[
    "000000000000000",
    "111111111111111",
    "aaaaaaaaaaaaaaa",
    "123456789012345",
    "1234567890123456",
    "12345678901234567890",
    "12345678987654321",
    "123456789abcdef",
    "abcdefghijklmnopqrstuvwxyz",
    "correct horse battery staple",
    "correcthorsebatterystaple",
    "iloveyouiloveyou",
    "password1234567",
    "password12345678",
    "password123456789",
    "passwordpassword",
    "passwordpassword1",
    "qwertyuiopasdfgh",
    "qwertyuiopasdfghjkl",
    "qwertyuiopasdfghjklzxcvbnm",
    "thisisapassword",
    "thisismypassword",
];

/// Validate a new password as Unicode code points, without rewriting it.
pub fn validate_password(password: &str) -> Result<(), &'static str> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err("Password too short");
    }
    let candidate = password.trim();
    if candidate.is_empty()
        || COMMON
            .iter()
            .any(|item| candidate.eq_ignore_ascii_case(item))
    {
        return Err("Choose a less common password");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! New passwords count code points, independent of the UTF representation.

    use super::validate_password;

    #[test]
    fn unicode_policy() {
        assert!(validate_password(&"🌙🌕".repeat(7)).is_err());
        assert!(validate_password(&"🗝".repeat(15)).is_ok());
        assert!(validate_password(&format!("{}a", "🌙🌕".repeat(7))).is_ok());
        assert!(validate_password(&"🌙🌕".repeat(64)).is_ok());
        assert!(validate_password("PasswordPassword").is_err());
    }
}
