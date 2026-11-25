//! Advisory edit locking and atomic compare-and-rename replacement.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, bail};

/// Replace a configuration file with new contents, atomically, provided it is
/// still the file that was read.
pub(super) fn write_in_place(path: &Path, expected: &str, contents: &str) -> anyhow::Result<()> {
    let path = std::fs::canonicalize(path)
        .with_context(|| format!("failed to resolve {}", path.display()))?;
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "masque.toml".into());
    let metadata = std::fs::metadata(&path)
        .with_context(|| format!("failed to inspect {}", path.display()))?;

    let temp = TempPath(dir.join(format!(".{name}.new.{}", std::process::id())));

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temp.0)
        .with_context(|| format!("failed to create {}", temp.0.display()))?;

    file.write_all(contents.as_bytes())
        .with_context(|| format!("failed to write {}", temp.0.display()))?;
    #[cfg(unix)]
    preserve_owner(&file, &metadata)?;
    file.set_permissions(metadata.permissions())
        .with_context(|| format!("failed to set the mode of {}", temp.0.display()))?;
    file.sync_all()
        .with_context(|| format!("failed to sync {}", temp.0.display()))?;
    drop(file);

    let current = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to re-read {}", path.display()))?;
    if current != expected {
        bail!(
            "{} changed while this edit was being prepared, and applying it would discard \
             that change; nothing was written, so run the command again",
            path.display()
        );
    }

    std::fs::rename(&temp.0, &path)
        .with_context(|| format!("failed to replace {}", path.display()))?;
    temp.keep();

    if let Ok(dir) = std::fs::File::open(dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

#[cfg(unix)]
fn preserve_owner(file: &std::fs::File, original: &std::fs::Metadata) -> anyhow::Result<()> {
    use std::os::fd::AsRawFd as _;
    use std::os::unix::fs::MetadataExt as _;

    let current = file.metadata()?;
    if current.uid() == original.uid() && current.gid() == original.gid() {
        return Ok(());
    }

    // SAFETY: a descriptor we own, with ids read from the file being replaced.
    let changed = unsafe { libc::fchown(file.as_raw_fd(), original.uid(), original.gid()) };
    if changed != 0 {
        return Err(std::io::Error::last_os_error()).context(
            "failed to keep the configuration file's owner; run this as root or as the \
             file's owner",
        );
    }
    Ok(())
}

/// An advisory lock held for one edit, from the first read to the rename.
pub(super) struct EditLock {
    #[cfg(unix)]
    file: std::fs::File,
}

impl EditLock {
    #[cfg(unix)]
    pub(super) fn acquire(config_path: &Path) -> anyhow::Result<Self> {
        use std::os::fd::AsRawFd as _;

        let path = lock_path(config_path);
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(false);
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options
            .open(&path)
            .with_context(|| format!("failed to open the edit lock {}", path.display()))?;

        // SAFETY: a descriptor this function owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::WouldBlock {
                bail!(
                    "another masque-server is editing {}; finish or cancel it first",
                    config_path.display()
                );
            }
            return Err(error).with_context(|| format!("failed to lock {}", path.display()));
        }

        Ok(Self { file })
    }

    #[cfg(not(unix))]
    pub(super) fn acquire(_config_path: &Path) -> anyhow::Result<Self> {
        Ok(Self {})
    }
}

#[cfg(unix)]
impl Drop for EditLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        // SAFETY: our own descriptor, still open until this returns.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(unix)]
fn lock_path(config_path: &Path) -> PathBuf {
    let name = config_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "masque.toml".into());
    config_path.with_file_name(format!(".{name}.lock"))
}

/// A temporary file that is removed unless the rename claimed it.
struct TempPath(PathBuf);

impl TempPath {
    fn keep(self) {
        std::mem::forget(self);
    }
}

impl Drop for TempPath {
    fn drop(&mut self) {
        std::fs::remove_file(&self.0).ok();
    }
}
