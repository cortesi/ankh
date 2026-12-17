//! Configuration file handling for Ankh admin CLIs.
//!
//! Stores profiles with base URLs and authentication tokens in a
//! product-selected TOML file.

use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::{
    CommonRuntime,
    error::{Error, Result},
};

/// Reserve a private destination before minting an irretrievable credential.
/// Never follow a symlink or overwrite previous credentials.
pub struct TokenFile<'a> {
    /// Private temporary file in the destination directory.
    file: NamedTempFile,
    /// New path to publish only after the token is written.
    path: &'a Path,
}

impl<'a> TokenFile<'a> {
    /// Check the destination before requesting a token.
    pub fn prepare(runtime: &'a CommonRuntime) -> Result<Self> {
        let path = runtime
            .token_out
            .as_deref()
            .ok_or(Error::InvalidInput("supply --token-out NEW_FILE"))?;
        if path.try_exists()? || path.is_symlink() {
            return Err(Error::InvalidInput("choose a new token file"));
        }
        let file = NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
        Ok(Self { file, path })
    }

    /// Persist a token in a new, owner-only file.
    pub fn save(mut self, token: &str) -> Result<()> {
        self.file.write_all(token.as_bytes())?;
        self.file.as_file().sync_all()?;
        self.file
            .persist_noclobber(self.path)
            .map_err(|e| e.error)?;
        Ok(())
    }
}

/// Configuration file structure.
#[derive(Default, Serialize, Deserialize)]
pub struct Config {
    /// Default profile name to use.
    #[serde(default)]
    pub default_profile: Option<String>,

    /// Named profiles.
    #[serde(default, rename = "profile")]
    pub profiles: HashMap<String, Profile>,
}

/// A named profile with connection settings.
#[derive(Clone, Serialize, Deserialize)]
pub struct Profile {
    /// Base URL for the admin API (e.g., "http://localhost:8080").
    pub base_url: String,

    /// Product that issued this credential.
    #[serde(default)]
    pub product: Option<String>,
    /// Destination at login, independent of editable connection settings.
    #[serde(default)]
    pub token_destination: Option<String>,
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
        let config: Self =
            toml::from_str(&content).map_err(|_| Error::Config("invalid profile file".into()))?;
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
        write_private_file(path, |file| file.write_all(content.as_bytes()))?;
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
                product: None,
                token_destination: None,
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

/// A same-directory rename leaves the previous credentials intact on failure.
fn write_private_file(
    path: &Path,
    write: impl FnOnce(&mut NamedTempFile) -> io::Result<()>,
) -> io::Result<()> {
    let mut file = NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    write(&mut file)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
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

    #[cfg(unix)]
    #[test]
    fn interrupted_replacement_does_not_change_the_previous_file() {
        use std::io::{self, Write};
        let temp = TempDir::new("interrupt");
        let path = temp.0.join("cli.toml");
        fs::write(&path, "previous").unwrap();
        let failed = super::write_private_file(&path, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("interrupted"))
        });
        assert!(failed.is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "previous");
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
