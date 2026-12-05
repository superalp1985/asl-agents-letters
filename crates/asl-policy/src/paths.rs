use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::path::{Path, PathBuf};
#[cfg(windows)]
use std::path::{Component, Prefix};
#[cfg(target_os = "linux")]
use std::{fs::File, os::unix::fs::MetadataExt, sync::Arc};
#[cfg(windows)]
use std::{fs::File, sync::Arc};

use asl_types::error::AslError;

#[cfg(target_os = "linux")]
use crate::platform::linux::handles;
#[cfg(windows)]
use crate::platform::windows::handles;

const MAX_SOURCE_BYTES: u64 = 68_719_476_736;
const MAX_COMPONENTS: usize = 128;

/// Reads one explicitly selected local file without granting directory access.
pub fn read_local_selection(
    path: &Path,
    protected_root: &Path,
    max_bytes: usize,
) -> Result<Vec<u8>, AslError> {
    #[cfg(windows)]
    {
        handles::read_local_selection(path, protected_root, max_bytes)
    }
    #[cfg(target_os = "linux")]
    {
        handles::read_local_selection(path, protected_root, max_bytes)
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (path, protected_root, max_bytes);
        Err(AslError::PlatformUnavailable)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileIdentity {
    pub volume_serial: u64,
    pub file_id: [u8; 16],
}

#[derive(Clone, Debug)]
pub struct SourceRules {
    extensions: BTreeSet<String>,
    max_file_bytes: u64,
}

impl SourceRules {
    pub fn new(
        extensions: impl IntoIterator<Item = String>,
        max_file_bytes: u64,
    ) -> Result<Self, AslError> {
        let mut allowed = BTreeSet::new();
        for extension in extensions {
            if extension.is_empty() || !extension.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
                return Err(AslError::PolicyDenied);
            }
            allowed.insert(extension.to_ascii_lowercase());
        }
        if allowed.is_empty() || max_file_bytes > MAX_SOURCE_BYTES {
            return Err(AslError::PolicyDenied);
        }
        Ok(Self {
            extensions: allowed,
            max_file_bytes,
        })
    }
}

pub fn canonicalize_existing_local_path(path: &Path) -> Result<PathBuf, AslError> {
    if !path.is_absolute() || !path.is_dir() {
        return Err(AslError::NotFound);
    }
    for component in path.ancestors() {
        let metadata = fs::symlink_metadata(component)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(AslError::InvalidStorageRoot);
            }
        }
        #[cfg(not(windows))]
        if metadata.file_type().is_symlink() {
            return Err(AslError::InvalidStorageRoot);
        }
    }
    let canonical = path.canonicalize()?;
    #[cfg(windows)]
    {
        let text = canonical.to_string_lossy();
        if let Some(path) = text.strip_prefix(r"\\?\") {
            return Ok(PathBuf::from(path));
        }
    }
    Ok(canonical)
}

/// A local filesystem capability. The broker must separately authorize the
/// resource and revalidate its policy permit before import or disclosure.
pub struct SourceGrant {
    #[cfg(windows)]
    root: handles::SourceRoot,
    #[cfg(target_os = "linux")]
    root: handles::SourceRoot,
    #[cfg(not(any(windows, target_os = "linux")))]
    unavailable: std::convert::Infallible,
    rules: SourceRules,
}

impl SourceGrant {
    pub fn open(root: &Path, protected_root: &Path, rules: SourceRules) -> Result<Self, AslError> {
        validate_absolute(root)?;
        validate_absolute(protected_root)?;
        #[cfg(windows)]
        {
            Ok(Self {
                root: handles::SourceRoot::open(root, protected_root)?,
                rules,
            })
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                root: handles::SourceRoot::open(root, protected_root)?,
                rules,
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = rules;
            Err(AslError::PlatformUnavailable)
        }
    }

    pub fn restore(
        root: &Path,
        protected_root: &Path,
        rules: SourceRules,
        expected: &FileIdentity,
    ) -> Result<Self, AslError> {
        let grant = Self::open(root, protected_root, rules)?;
        if grant.identity() != expected {
            return Err(AslError::NotFound);
        }
        Ok(grant)
    }

    #[cfg(windows)]
    pub(crate) fn directory_watch(
        &self,
    ) -> io::Result<crate::platform::windows::reconcile_watch::DirectoryWatch> {
        self.root.directory_watch()
    }

    pub fn identity(&self) -> &FileIdentity {
        #[cfg(windows)]
        {
            self.root.identity()
        }
        #[cfg(target_os = "linux")]
        {
            self.root.identity()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }
}

pub struct AuthorizedFile {
    #[cfg(windows)]
    inner: handles::SourceFile,
    #[cfg(target_os = "linux")]
    inner: handles::SourceFile,
    #[cfg(not(any(windows, target_os = "linux")))]
    unavailable: std::convert::Infallible,
}

/// A pinned local destination that can only create new files beneath its root.
pub struct WriteGrant {
    #[cfg(windows)]
    root: handles::SourceRoot,
    #[cfg(target_os = "linux")]
    root: Arc<handles::SourceRoot>,
    #[cfg(not(any(windows, target_os = "linux")))]
    unavailable: std::convert::Infallible,
}

pub struct AuthorizedWriteFile {
    #[cfg(windows)]
    inner: File,
    #[cfg(windows)]
    _pins: Vec<Arc<File>>,
    #[cfg(windows)]
    root_identity: FileIdentity,
    #[cfg(windows)]
    retained: bool,
    #[cfg(target_os = "linux")]
    inner: File,
    #[cfg(target_os = "linux")]
    root: Arc<handles::SourceRoot>,
    #[cfg(target_os = "linux")]
    identity: FileIdentity,
    #[cfg(target_os = "linux")]
    root_identity: FileIdentity,
    #[cfg(target_os = "linux")]
    current_name: String,
    #[cfg(target_os = "linux")]
    retained: bool,
    #[cfg(not(any(windows, target_os = "linux")))]
    unavailable: std::convert::Infallible,
}

impl WriteGrant {
    pub fn open(root: &Path, protected_root: &Path) -> Result<Self, AslError> {
        validate_absolute(root)?;
        validate_absolute(protected_root)?;
        #[cfg(windows)]
        {
            Ok(Self {
                root: handles::SourceRoot::open(root, protected_root)?,
            })
        }
        #[cfg(target_os = "linux")]
        {
            Ok(Self {
                root: Arc::new(handles::SourceRoot::open(root, protected_root)?),
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (root, protected_root);
            Err(AslError::PlatformUnavailable)
        }
    }

    pub fn restore(
        root: &Path,
        protected_root: &Path,
        expected: &FileIdentity,
    ) -> Result<Self, AslError> {
        let grant = Self::open(root, protected_root)?;
        if grant.identity() != expected {
            return Err(AslError::NotFound);
        }
        Ok(grant)
    }

    pub fn identity(&self) -> &FileIdentity {
        #[cfg(windows)]
        {
            self.root.identity()
        }
        #[cfg(target_os = "linux")]
        {
            self.root.identity()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }

    /// Validate a local inbox filename for the same rules used at creation, without opening it.
    pub fn filename(relative: &Path) -> Result<String, AslError> {
        let mut components = validated_relative(relative)?;
        if components.len() != 1 {
            return Err(AslError::NotFound);
        }
        components.pop().ok_or(AslError::NotFound)
    }

    pub fn create_new(&self, relative: &Path) -> Result<AuthorizedWriteFile, AslError> {
        let name = Self::filename(relative)?;
        #[cfg(windows)]
        {
            let root_identity = self.identity().clone();
            let inner = self.root.create_new_file(&name)?;
            Ok(AuthorizedWriteFile {
                inner,
                _pins: self.root.write_pins(),
                root_identity,
                retained: false,
            })
        }
        #[cfg(target_os = "linux")]
        {
            let file = self.root.create_new_file(&name)?;
            let root_identity = self.identity().clone();
            let identity = self.root.file_identity(&file)?;
            Ok(AuthorizedWriteFile {
                inner: file,
                root: Arc::clone(&self.root),
                root_identity,
                current_name: name,
                retained: false,
                identity,
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = name;
            Err(AslError::PlatformUnavailable)
        }
    }

    pub fn open_existing(
        &self,
        relative: &Path,
        expected: &FileIdentity,
    ) -> Result<AuthorizedWriteFile, AslError> {
        let components = validated_relative(relative)?;
        if components.len() != 1 || expected.volume_serial != self.identity().volume_serial {
            return Err(AslError::NotFound);
        }
        #[cfg(windows)]
        {
            let file = self.root.open_existing_write_file(&components[0])?;
            if self.root.file_identity(&file)? != *expected {
                return Err(AslError::PolicyDenied);
            }
            Ok(AuthorizedWriteFile {
                inner: file,
                _pins: self.root.write_pins(),
                root_identity: self.identity().clone(),
                retained: true,
            })
        }
        #[cfg(target_os = "linux")]
        {
            let name = components.into_iter().next().ok_or(AslError::NotFound)?;
            let file = self.root.open_existing_write_file(&name)?;
            let identity = self.root.file_identity(&file)?;
            if &identity != expected {
                return Err(AslError::PolicyDenied);
            }
            Ok(AuthorizedWriteFile {
                inner: file,
                root: Arc::clone(&self.root),
                root_identity: self.identity().clone(),
                current_name: name,
                retained: true,
                identity,
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = components;
            Err(AslError::PlatformUnavailable)
        }
    }

    pub fn rename_new(
        &self,
        file: &mut AuthorizedWriteFile,
        relative: &Path,
    ) -> Result<(), AslError> {
        let components = validated_relative(relative)?;
        if components.len() != 1 {
            return Err(AslError::NotFound);
        }
        #[cfg(windows)]
        {
            self.root
                .rename_file(&file.inner, &file.root_identity, &components[0])?;
            file.retained = true;
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            if file.root_identity != *self.identity() {
                return Err(AslError::PolicyDenied);
            }
            let target = components.into_iter().next().ok_or(AslError::NotFound)?;
            file.root
                .rename_new(&file.inner, &file.current_name, &target)?;
            file.current_name = target;
            file.retained = true;
            Ok(())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = (file, components);
            Err(AslError::PlatformUnavailable)
        }
    }
}

impl AuthorizedWriteFile {
    pub fn identity(&self) -> Result<FileIdentity, AslError> {
        #[cfg(windows)]
        {
            let id = windows_file_identity(&self.inner)?;
            if id.volume_serial != self.root_identity.volume_serial {
                return Err(AslError::PolicyDenied);
            }
            Ok(id)
        }
        #[cfg(target_os = "linux")]
        {
            let id = self.root.file_identity(&self.inner)?;
            if id != self.identity || id.volume_serial != self.root_identity.volume_serial {
                return Err(AslError::PolicyDenied);
            }
            Ok(id)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }

    pub fn set_len(&mut self, length: u64) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.inner.set_len(length)
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.set_len(length)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = length;
            match self.unavailable {}
        }
    }

    pub fn len(&self) -> io::Result<u64> {
        #[cfg(windows)]
        {
            self.inner.metadata().map(|metadata| metadata.len())
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.metadata().map(|metadata| metadata.len())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }

    pub fn is_empty(&self) -> io::Result<bool> {
        self.len().map(|length| length == 0)
    }

    pub fn last_write_stamp(&self) -> io::Result<u64> {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            self.inner
                .metadata()
                .map(|metadata| metadata.last_write_time())
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.metadata().map(|metadata| {
                (metadata.mtime() as u64)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(metadata.mtime_nsec() as u64)
            })
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }

    pub fn retain(&mut self) {
        #[cfg(windows)]
        {
            self.retained = true;
        }
        #[cfg(target_os = "linux")]
        {
            self.retained = true;
        }
    }

    pub fn remove(&mut self) -> Result<(), AslError> {
        #[cfg(windows)]
        {
            crate::platform::windows::handles::snapshot::mark_delete(&self.inner)?;
            self.retained = true;
            Ok(())
        }
        #[cfg(target_os = "linux")]
        {
            let identity = self.root.file_identity(&self.inner)?;
            self.root
                .unlink_if_identity(&self.current_name, &identity)?;
            self.retained = true;
            Ok(())
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }

    pub fn sync_all(&self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.inner.sync_all()
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.sync_all()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }
}

#[cfg(windows)]
fn windows_file_identity(file: &File) -> Result<FileIdentity, AslError> {
    crate::platform::windows::handles::file_identity(file)
}

impl Drop for AuthorizedWriteFile {
    fn drop(&mut self) {
        #[cfg(windows)]
        if !self.retained {
            let _ = handles::snapshot::mark_delete(&self.inner);
        }
        #[cfg(target_os = "linux")]
        if !self.retained
            && let Ok(identity) = self.root.file_identity(&self.inner)
        {
            let _ = self.root.unlink_if_identity(&self.current_name, &identity);
        }
    }
}

impl Write for AuthorizedWriteFile {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            self.inner.write(buffer)
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.write(buffer)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = buffer;
            match self.unavailable {}
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        #[cfg(windows)]
        {
            self.inner.flush()
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.flush()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }
}

impl AuthorizedFile {
    pub fn identity(&self) -> &FileIdentity {
        #[cfg(windows)]
        {
            self.inner.identity()
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.identity()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }

    pub fn len(&self) -> u64 {
        #[cfg(windows)]
        {
            self.inner.len()
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.len()
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            match self.unavailable {}
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Read for AuthorizedFile {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            self.inner.read(buffer)
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.read(buffer)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = buffer;
            match self.unavailable {}
        }
    }
}

impl Read for AuthorizedWriteFile {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        #[cfg(windows)]
        {
            self.inner.read(buffer)
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.read(buffer)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = buffer;
            match self.unavailable {}
        }
    }
}

impl Seek for AuthorizedWriteFile {
    fn seek(&mut self, position: io::SeekFrom) -> io::Result<u64> {
        #[cfg(windows)]
        {
            self.inner.seek(position)
        }
        #[cfg(target_os = "linux")]
        {
            self.inner.seek(position)
        }
        #[cfg(not(any(windows, target_os = "linux")))]
        {
            let _ = position;
            match self.unavailable {}
        }
    }
}

pub fn open_authorized_source(
    grant: &SourceGrant,
    relative: &Path,
) -> Result<AuthorizedFile, AslError> {
    let components = validated_relative(relative)?;
    let extension = relative
        .extension()
        .and_then(|extension| extension.to_str())
        .ok_or(AslError::NotFound)?;
    if !grant
        .rules
        .extensions
        .contains(&extension.to_ascii_lowercase())
    {
        return Err(AslError::NotFound);
    }
    #[cfg(windows)]
    {
        Ok(AuthorizedFile {
            inner: grant
                .root
                .open_file(&components, grant.rules.max_file_bytes)?,
        })
    }
    #[cfg(target_os = "linux")]
    {
        Ok(AuthorizedFile {
            inner: grant
                .root
                .open_file(&components, grant.rules.max_file_bytes)?,
        })
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        let _ = (components, grant.rules.max_file_bytes);
        Err(AslError::PlatformUnavailable)
    }
}

#[cfg(windows)]
fn validate_absolute(path: &Path) -> Result<(), AslError> {
    let mut components = path.components();
    if !matches!(components.next(), Some(Component::Prefix(prefix))
        if matches!(prefix.kind(), Prefix::Disk(_)))
        || !matches!(components.next(), Some(Component::RootDir))
    {
        return Err(AslError::InvalidStorageRoot);
    }
    let value = path.to_str().ok_or(AslError::InvalidStorageRoot)?;
    let suffix = value.get(3..).ok_or(AslError::InvalidStorageRoot)?;
    if suffix.is_empty() {
        return Ok(());
    }
    validated_relative(Path::new(suffix)).map_err(|_| AslError::InvalidStorageRoot)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_absolute(path: &Path) -> Result<(), AslError> {
    if !path.is_absolute() || path == Path::new("/") {
        return Err(AslError::InvalidStorageRoot);
    }
    let relative = path
        .strip_prefix("/")
        .map_err(|_| AslError::InvalidStorageRoot)?;
    validated_relative(relative).map_err(|_| AslError::InvalidStorageRoot)?;
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
fn validate_absolute(_: &Path) -> Result<(), AslError> {
    Err(AslError::PlatformUnavailable)
}

#[cfg(windows)]
pub(crate) fn validated_relative(path: &Path) -> Result<Vec<String>, AslError> {
    let text = path.to_str().ok_or(AslError::NotFound)?;
    let mut result = Vec::new();
    // Validate raw components too: Path::components normalizes "." and repeated
    // separators, which would otherwise hide alternate spellings.
    for part in text.split(['\\', '/']) {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with([' ', '.'])
            || part.chars().any(|value| {
                value.is_control() || matches!(value, ':' | '*' | '?' | '"' | '<' | '>' | '|')
            })
            || part.encode_utf16().count() > 255
            || is_device_name(part)
        {
            return Err(AslError::NotFound);
        }
        result.push(part.to_owned());
        if result.len() > MAX_COMPONENTS {
            return Err(AslError::NotFound);
        }
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
pub(crate) fn validated_relative(path: &Path) -> Result<Vec<String>, AslError> {
    let text = path.to_str().ok_or(AslError::NotFound)?;
    let mut result = Vec::new();
    for part in text.split(['\\', '/']) {
        if part.is_empty()
            || part == "."
            || part == ".."
            || part.ends_with([' ', '.'])
            || part.chars().any(|value| {
                value.is_control() || matches!(value, ':' | '*' | '?' | '"' | '<' | '>' | '|')
            })
            || part.len() > 255
            || part.encode_utf16().count() > 255
            || is_device_name(part)
        {
            return Err(AslError::NotFound);
        }
        result.push(part.to_owned());
        if result.len() > MAX_COMPONENTS {
            return Err(AslError::NotFound);
        }
    }
    Ok(result)
}

#[cfg(not(any(windows, target_os = "linux")))]
pub(crate) fn validated_relative(_: &Path) -> Result<Vec<String>, AslError> {
    Err(AslError::PlatformUnavailable)
}

fn is_device_name(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or("").trim_end_matches(' ');
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
    ) || ["COM", "LPT"].iter().any(|prefix| {
        upper.strip_prefix(prefix).is_some_and(|suffix| {
            matches!(suffix, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9")
                || matches!(suffix, "\u{b9}" | "\u{b2}" | "\u{b3}")
        })
    })
}
