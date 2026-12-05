//! Confine tenant file references to the tenant asset directory.

use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfineError {
    /// The reference is absolute or has a prefix.
    NotRelative,
    /// The reference contains `..` or is empty.
    BadComponent,
    /// The asset root cannot be resolved.
    RootUnavailable,
    /// The file (or its parent directory) does not exist.
    NotFound,
    /// The resolved path leaves the asset root (symlink, dangling link, ...).
    Escape,
    /// Another I/O failure; the OS error text is intentionally not kept.
    Io,
}

impl std::fmt::Display for ConfineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotRelative => "path must be relative to the tenant asset directory",
            Self::BadComponent => "path must not be empty or contain '..'",
            Self::RootUnavailable => "tenant asset directory is unavailable",
            Self::NotFound => "file not found in the tenant asset directory",
            Self::Escape => "path resolves outside the tenant asset directory",
            Self::Io => "file in the tenant asset directory is unreadable",
        })
    }
}

impl std::error::Error for ConfineError {}

fn map_io(err: &std::io::Error) -> ConfineError {
    match err.kind() {
        ErrorKind::NotFound => ConfineError::NotFound,
        _ => ConfineError::Io,
    }
}

/// Resolve `relative` inside `root`. Relative paths only, no `..`, root or prefix components;
/// symlinks are followed and the canonical result must lie under the canonical root. A final
/// component that does not exist yet is allowed when its parent resolves inside the root; a
/// dangling symlink as final component is refused. The file need not be a regular file.
pub fn confine_path(root: &Path, relative: &Path) -> Result<PathBuf, ConfineError> {
    if relative.has_root() {
        return Err(ConfineError::NotRelative);
    }
    let mut cleaned = PathBuf::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => cleaned.push(part),
            Component::CurDir => {}
            Component::ParentDir => return Err(ConfineError::BadComponent),
            Component::RootDir | Component::Prefix(_) => return Err(ConfineError::NotRelative),
        }
    }
    if cleaned.as_os_str().is_empty() {
        return Err(ConfineError::BadComponent);
    }
    let canonical_root = root
        .canonicalize()
        .map_err(|_| ConfineError::RootUnavailable)?;
    let joined = canonical_root.join(&cleaned);
    let resolved = match joined.canonicalize() {
        Ok(path) => path,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            // A dangling symlink would be followed on creation: refuse it.
            if std::fs::symlink_metadata(&joined).is_ok() {
                return Err(ConfineError::Escape);
            }
            let (Some(parent), Some(name)) = (joined.parent(), joined.file_name()) else {
                return Err(ConfineError::BadComponent);
            };
            parent.canonicalize().map_err(|e| map_io(&e))?.join(name)
        }
        Err(err) => return Err(map_io(&err)),
    };
    if resolved.starts_with(&canonical_root) {
        Ok(resolved)
    } else {
        Err(ConfineError::Escape)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn setup() -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        // Unique scratch directory under the system temp dir, removed by the caller.
        static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let base = std::env::temp_dir().join(format!(
            "ferrum-confine-{}-{n}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let root = base.join("acme");
        let other = base.join("globex");
        fs::create_dir_all(root.join("sub")).expect("mkdir root");
        fs::create_dir_all(&other).expect("mkdir other");
        fs::write(root.join("cert.pem"), b"x").expect("write");
        fs::write(root.join("sub/k.pem"), b"x").expect("write");
        fs::write(other.join("secret.pem"), b"s").expect("write");
        (base, root, other)
    }

    #[test]
    fn fr17_confine_path_accepts_inside() {
        let (base, root, _) = setup();
        let canonical = root.canonicalize().expect("canon");
        assert_eq!(
            confine_path(&root, Path::new("cert.pem")),
            Ok(canonical.join("cert.pem"))
        );
        assert_eq!(
            confine_path(&root, Path::new("./sub/k.pem")),
            Ok(canonical.join("sub/k.pem"))
        );
        // not-yet-existing final file: parent canonicalised
        assert_eq!(
            confine_path(&root, Path::new("sub/new.pem")),
            Ok(canonical.join("sub/new.pem"))
        );
        // a directory is fine here
        assert!(confine_path(&root, Path::new("sub")).is_ok());
        let _ = fs::remove_dir_all(base);
    }

    #[test]
    fn fr17_confine_path_rejects_escape() {
        let (base, root, other) = setup();
        assert_eq!(
            confine_path(&root, Path::new("../globex/secret.pem")),
            Err(ConfineError::BadComponent)
        );
        assert_eq!(
            confine_path(&root, Path::new("sub/../../globex/secret.pem")),
            Err(ConfineError::BadComponent)
        );
        assert_eq!(
            confine_path(&root, &other.join("secret.pem")),
            Err(ConfineError::NotRelative)
        );
        assert_eq!(
            confine_path(&root, Path::new("/etc/passwd")),
            Err(ConfineError::NotRelative)
        );
        assert_eq!(
            confine_path(&root, Path::new("")),
            Err(ConfineError::BadComponent)
        );
        assert_eq!(
            confine_path(&root, Path::new(".")),
            Err(ConfineError::BadComponent)
        );
        assert_eq!(
            confine_path(&root, Path::new("missing/new.pem")),
            Err(ConfineError::NotFound)
        );
        assert_eq!(
            confine_path(&base.join("no-such-root"), Path::new("a")),
            Err(ConfineError::RootUnavailable)
        );
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn fr17_confine_path_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;
        let (base, root, other) = setup();
        symlink(other.join("secret.pem"), root.join("link.pem")).expect("file link");
        symlink(&other, root.join("dirlink")).expect("dir link");
        symlink(base.join("does-not-exist"), root.join("dangling.pem")).expect("dangling");
        symlink(root.join("cert.pem"), root.join("inside.pem")).expect("inside link");
        assert_eq!(
            confine_path(&root, Path::new("link.pem")),
            Err(ConfineError::Escape)
        );
        assert_eq!(
            confine_path(&root, Path::new("dirlink/secret.pem")),
            Err(ConfineError::Escape)
        );
        assert_eq!(
            confine_path(&root, Path::new("dirlink/new.pem")),
            Err(ConfineError::Escape)
        );
        assert_eq!(
            confine_path(&root, Path::new("dangling.pem")),
            Err(ConfineError::Escape)
        );
        // positive control: a symlink that stays inside the root resolves to its target
        assert_eq!(
            confine_path(&root, Path::new("inside.pem")),
            Ok(root.canonicalize().expect("canon").join("cert.pem"))
        );
        let _ = fs::remove_dir_all(base);
    }

    #[cfg(unix)]
    #[test]
    fn fr17_confine_path_non_utf8_is_safe() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let (base, root, _) = setup();
        let name = Path::new(OsStr::from_bytes(b"caf\xff.pem"));
        // does not exist: parent resolves, no panic
        assert!(confine_path(&root, name).is_ok());
        // Some filesystems (APFS) refuse non-UTF-8 names; only assert when the write works.
        if fs::write(root.join(name), b"x").is_ok() {
            assert!(confine_path(&root, name).is_ok());
        }
        let bad = Path::new(OsStr::from_bytes(b"..\xff/x"));
        let _ = confine_path(&root, bad);
        assert_eq!(
            confine_path(&root, Path::new(OsStr::from_bytes(b"a/../\xff"))),
            Err(ConfineError::BadComponent)
        );
        let _ = fs::remove_dir_all(base);
    }
}
