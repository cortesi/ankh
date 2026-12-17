//! The queue directory: the native store of the offline queue.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

use pinpoint_types::{ReportId, api::UPLOAD_LIMIT};

use crate::{
    outbox::QueueStore,
    queue::{Entry, EntryState},
};

/// The file of the entries that the server has not received.
const QUEUE_FILE: &str = "queue.json";
/// The file of the list of sent bug reports, with their receipts.
const SENT_FILE: &str = "sent.json";
/// The directory of the bundles of the queued entries.
const BUNDLES_DIR: &str = "bundles";

/// The store of the offline queue in a directory of the person.
///
/// The directory holds `queue.json`, `sent.json`, and one bundle file for each
/// entry that the server has not received. On Unix, the directories have mode
/// `0700` and the files mode `0600`, so only the owner reads them. Each write
/// goes to a temporary file first, which a rename then replaces, so a crash
/// leaves the old file or the new one.
#[derive(Debug, Clone)]
pub struct QueueDir {
    /// The root directory.
    root: PathBuf,
}

impl QueueDir {
    /// Opens the queue directory `root`, and makes it when it is missing.
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        make_private_dir(&root.join(BUNDLES_DIR))?;
        make_private_dir(&root)?;
        Ok(Self { root })
    }

    /// Returns the path of the bundle of an entry.
    fn bundle_path(&self, report_id: ReportId) -> PathBuf {
        self.root
            .join(BUNDLES_DIR)
            .join(format!("{report_id}.{}", crate::FILE_EXTENSION))
    }

    /// Copy the saved file directly so even an oversized legacy bundle needs
    /// bounded memory.
    pub(crate) fn export(&self, report_id: ReportId, path: &Path) -> Result<(), String> {
        let mut source =
            File::open(self.bundle_path(report_id)).map_err(|error| error.to_string())?;
        replace_private(path, |file| io::copy(&mut source, file).map(|_| ()))
    }

    /// Reads one entry file, or no entries when the file is missing.
    fn read_entries(&self, name: &str) -> Result<Vec<Entry>, String> {
        let path = self.root.join(name);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|error| format!("{}: {error}", path.display())),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Vec::new()),
            Err(error) => Err(format!("{}: {error}", path.display())),
        }
    }
}

impl QueueStore for QueueDir {
    fn load(&self) -> Result<Vec<Entry>, String> {
        let mut entries = self.read_entries(SENT_FILE)?;
        entries.extend(self.read_entries(QUEUE_FILE)?);
        Ok(entries)
    }

    fn save(&self, entries: &[Entry]) -> Result<(), String> {
        let (sent, queued): (Vec<&Entry>, Vec<&Entry>) = entries
            .iter()
            .partition(|entry| matches!(entry.state, EntryState::Sent { .. }));
        for (name, entries) in [(SENT_FILE, sent), (QUEUE_FILE, queued)] {
            let json = serde_json::to_vec_pretty(&entries)
                .expect("an entry holds only strings, integers, and times");
            write_private(&self.root.join(name), &json)?;
        }
        Ok(())
    }

    fn write_bundle(&self, report_id: ReportId, bytes: &[u8]) -> Result<(), String> {
        write_private(&self.bundle_path(report_id), bytes)
    }

    fn bundle_size(&self, report_id: ReportId) -> Result<u64, String> {
        fs::metadata(self.bundle_path(report_id))
            .map(|meta| meta.len())
            .map_err(|error| error.to_string())
    }

    fn read_bundle(&self, report_id: ReportId) -> Result<Vec<u8>, String> {
        let path = self.bundle_path(report_id);
        let mut bytes = Vec::new();
        File::open(&path)
            .and_then(|file| file.take(UPLOAD_LIMIT + 1).read_to_end(&mut bytes))
            .map_err(|error| format!("{}: {error}", path.display()))?;
        Ok(bytes)
    }

    fn remove_bundle(&self, report_id: ReportId) -> Result<(), String> {
        let path = self.bundle_path(report_id);
        match fs::remove_file(&path) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                Err(format!("{}: {error}", path.display()))
            }
            _ => Ok(()),
        }
    }
}

/// Makes a directory and its parents, and gives it owner-only permissions.
fn make_private_dir(path: &Path) -> Result<(), String> {
    fs::create_dir_all(path).map_err(|error| format!("{}: {error}", path.display()))?;
    set_mode(path, 0o700)
}

/// Writes a file with owner-only permissions through a temporary file and a
/// rename.
fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    replace_private(path, |file| file.write_all(bytes))
}

/// Publish a completed file only after the entire write succeeds.
fn replace_private(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> Result<(), String> {
    let temp = path.with_extension(format!("{}.partial", uuid::Uuid::new_v4()));
    let result = create_private(&temp)
        .and_then(|mut file| write(&mut file).and_then(|()| file.sync_all()))
        .and_then(|()| fs::rename(&temp, path));
    result.map_err(|error| {
        drop(fs::remove_file(&temp));
        format!("{}: {error}", path.display())
    })
}

/// Creates a file that only the owner can read and write.
fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

/// Sets the Unix mode of a path. On another platform, the directory keeps the
/// permissions of the profile of the person.
fn set_mode(path: &Path, mode: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .map_err(|error| format!("{}: {error}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
    Ok(())
}

#[cfg(test)]
mod tests {
    use chrono::{TimeZone, Utc};
    use pinpoint_types::api::SubmitReceipt;
    use uuid::Uuid;

    use super::*;
    use crate::queue::Binding;

    /// Returns an entry of report `index` in a state.
    fn entry(index: u128, state: EntryState) -> Entry {
        Entry {
            report_id: ReportId::from_uuid(Uuid::from_u128(index)),
            kind: "app_bug".into(),
            manifest_sha256: "aa".into(),
            size: 3,
            state,
        }
    }

    #[test]
    fn the_store_round_trips_with_owner_only_files() {
        let dir = tempfile::tempdir().unwrap();
        let store = QueueDir::open(dir.path().join("queue")).unwrap();
        let queued = entry(
            1,
            EntryState::Queued {
                binding: Binding {
                    session_id: "s1".into(),
                    account: "name@example.com".into(),
                },
            },
        );
        let sent = entry(
            2,
            EntryState::Sent {
                account: "name@example.com".into(),
                receipt: SubmitReceipt {
                    report_id: ReportId::from_uuid(Uuid::from_u128(2)),
                    received_at: Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
                    manifest_sha256: "aa".into(),
                },
            },
        );
        store.save(&[sent.clone(), queued.clone()]).unwrap();
        store.write_bundle(queued.report_id, b"abc").unwrap();
        assert_eq!(store.load().unwrap(), vec![sent, queued.clone()]);
        assert_eq!(store.read_bundle(queued.report_id).unwrap(), b"abc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            let root = dir.path().join("queue");
            assert_eq!(mode(&root), 0o700);
            assert_eq!(mode(&root.join(BUNDLES_DIR)), 0o700);
            assert_eq!(mode(&root.join(QUEUE_FILE)), 0o600);
            assert_eq!(mode(&root.join(SENT_FILE)), 0o600);
            assert_eq!(mode(&store.bundle_path(queued.report_id)), 0o600);
        }
        store.remove_bundle(queued.report_id).unwrap();
        store.remove_bundle(queued.report_id).unwrap();
        assert!(store.read_bundle(queued.report_id).is_err());
    }
}
