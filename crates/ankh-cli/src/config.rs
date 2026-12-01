//! Configuration file handling for Ankh admin CLIs.
//!
//! Stores profiles with base URLs and authentication tokens in a
//! product-selected TOML file.

use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Configuration file structure.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Config {
    /// Default profile name to use.
    #[serde(default)]
    pub default_profile: Option<String>,

    /// Named profiles.
    #[serde(default, rename = "profile")]
    pub profiles: HashMap<String, Profile>,
}

/// A named profile with connection settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    /// Base URL for the admin API (e.g., "http://localhost:8080").
    pub base_url: String,

    /// Bearer token for authentication.
    #[serde(default)]
    pub token: Option<String>,

    /// Token expiration time.
    #[serde(default)]
    pub token_expires_at: Option<DateTime<Utc>>,
}

impl Config {
    /// Returns the default config file path for a product config filename.
    pub fn path(filename: &str) -> Result<PathBuf> {
        dirs::home_dir()
            .map(|p| p.join(filename))
            .ok_or_else(|| Error::Config("could not determine home directory".into()))
    }

    /// Load config from an explicit path, creating an empty config if it
    /// doesn't exist.
    pub fn load_from_path(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let content = fs::read_to_string(path)?;
        let config: Self = toml::from_str(&content)?;
        Ok(config)
    }

    /// Save config to an explicit path.
    ///
    /// On Unix platforms, the file is created and tightened to mode `0600` so
    /// stored bearer tokens are not readable by other local users.
    pub fn save_to_path(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = toml::to_string_pretty(self)?;
        write_private_file(path, content.as_bytes())?;
        Ok(())
    }

    /// Get a profile by name, or the default profile if no name is specified.
    pub fn get_profile<'a>(&'a self, name: Option<&'a str>) -> Result<(&'a str, &'a Profile)> {
        let name = name
            .or(self.default_profile.as_deref())
            .ok_or(Error::NoProfile)?;

        let profile = self
            .profiles
            .get(name)
            .ok_or_else(|| Error::ProfileNotFound(name.to_string()))?;

        Ok((name, profile))
    }

    /// Get a mutable profile by name, or create it if it doesn't exist.
    pub fn get_or_create_profile(&mut self, name: &str, base_url: &str) -> &mut Profile {
        self.profiles
            .entry(name.to_string())
            .or_insert_with(|| Profile {
                base_url: base_url.to_string(),
                token: None,
                token_expires_at: None,
            })
    }

    /// Set the default profile.
    pub fn set_default_profile(&mut self, name: &str) {
        self.default_profile = Some(name.to_string());
    }
}

impl Profile {
    /// Get the token, returning an error if expired or missing.
    pub fn get_token(&self) -> Result<&str> {
        let token = self.token.as_deref().ok_or(Error::NoProfile)?;

        if let Some(expires) = &self.token_expires_at
            && expires <= &Utc::now()
        {
            return Err(Error::TokenExpired);
        }

        Ok(token)
    }
}

/// Write `bytes` to `path`, creating and enforcing `0600` permissions on Unix.
#[cfg(unix)]
fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use std::{
        fs::{OpenOptions, Permissions},
        io::Write,
        os::unix::fs::{OpenOptionsExt, PermissionsExt},
    };

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    file.set_permissions(Permissions::from_mode(0o600))?;
    file.write_all(bytes)?;
    Ok(())
}

/// Write `bytes` to `path` on non-Unix platforms.
#[cfg(not(unix))]
fn write_private_file(path: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::write(path, bytes)
}

#[cfg(test)]
mod tests {
    //! Tests for saved CLI configuration files.

    use std::{
        env, fs,
        path::PathBuf,
        process,
        sync::atomic::{AtomicU64, Ordering},
    };

    use super::Config;

    /// Monotonic counter for unique test temp directories.
    static NEXT_ID: AtomicU64 = AtomicU64::new(1);

    /// RAII guard for a temporary directory removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        /// Create a unique temporary directory for one test.
        fn new(label: &str) -> Self {
            let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let path =
                env::temp_dir().join(format!("ankh-cli-config-{label}-{}-{id}", process::id()));
            fs::create_dir_all(&path).expect("create temp dir");
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    /// Saving a new config creates it with `0600`, and re-saving tightens a
    /// pre-existing `0644` file to `0600`.
    #[cfg(unix)]
    #[test]
    fn save_to_path_sets_and_tightens_owner_only_permissions() {
        use std::{fs::Permissions, os::unix::fs::PermissionsExt};

        let temp = TempDir::new("perms");
        let path = temp.0.join("nested").join("cli.toml");

        let mut config = Config::default();
        config.set_default_profile("dev");
        let profile = config.get_or_create_profile("dev", "http://localhost:8080");
        profile.token = Some("secret-token".to_owned());

        config.save_to_path(&path).expect("save new config");
        let mode = fs::metadata(&path)
            .expect("stat new config")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);

        fs::set_permissions(&path, Permissions::from_mode(0o644))
            .expect("widen permissions to simulate legacy file");
        config.save_to_path(&path).expect("resave config");
        let tightened = fs::metadata(&path)
            .expect("stat resaved config")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(tightened, 0o600);

        let loaded = Config::load_from_path(&path).expect("reload saved config");
        let (name, loaded_profile) = loaded.get_profile(None).expect("get default profile");
        assert_eq!(name, "dev");
        assert_eq!(loaded_profile.token.as_deref(), Some("secret-token"));
    }
}
