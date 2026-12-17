//! The native I/O of the sheet and of the outbox. A host on a native target can
//! run the save or the load of an [`Effect`](crate::Effect) with [`save`] and
//! [`load`], after it asks the person for a path, for example in a file dialog.
//! [`HttpTransport`] and [`QueueDir`] are the transport and the store of an
//! [`Outbox`](crate::Outbox).

mod http;
mod queue_dir;

use std::{fs, path::Path};

pub use http::HttpTransport;
pub use queue_dir::QueueDir;

use crate::machine::Event;

/// Writes the bytes of a save to a file, and returns the result as an event.
pub fn save(path: &Path, bytes: &[u8]) -> Event {
    match fs::write(path, bytes) {
        Ok(()) => Event::SaveFinished,
        Err(error) => Event::SaveFailed(format!("{}: {error}", path.display())),
    }
}

/// Reads a file for a load, and returns the result as an event.
pub fn load(path: &Path) -> Event {
    match fs::read(path) {
        Ok(bytes) => Event::LoadFinished(bytes),
        Err(error) => Event::LoadFailed(format!("{}: {error}", path.display())),
    }
}

#[cfg(test)]
mod tests {
    use std::{env, process};

    use super::*;
    use crate::{machine::Effect, test_host::TestHost};

    #[test]
    fn save_and_load_a_file() {
        let dir = env::temp_dir().join(format!("pinpoint-egui-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.pinpoint");
        let mut sheet = TestHost::new().open();
        let Some(Effect::Save { bytes, .. }) = sheet.apply(Event::Save).unwrap() else {
            panic!("expected a save effect");
        };
        assert_eq!(save(&path, &bytes), Event::SaveFinished);
        sheet.apply(Event::SaveFinished).unwrap();
        assert_eq!(load(&path), Event::LoadFinished(bytes));
        assert!(matches!(
            load(&dir.join("missing")),
            Event::LoadFailed(message) if message.contains("missing")
        ));
        fs::remove_dir_all(&dir).unwrap();
    }
}
