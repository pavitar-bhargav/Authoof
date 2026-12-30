//! Symlink-safe filesystem helpers for CLI output paths.

use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

/// Write `contents` to `path`, refusing to follow a symlink at the target.
///
/// Project roots may be untrusted repositories. A checked-in symlink at an
/// output path (for example `authoof.yaml` or `.authoof-baseline.json`) must
/// not redirect a write to a file outside the project.
pub fn write_file(path: &Path, contents: &str) -> io::Result<()> {
    reject_symlink(path)?;
    fs::write(path, contents)
}

/// Create `path` as a directory, refusing a symlink at the directory itself.
pub fn create_dir_all(path: &Path) -> io::Result<()> {
    reject_symlink(path)?;
    fs::create_dir_all(path)
}

/// Ensure the parent directory of an output file exists.
///
/// An output path outside the project may sit beneath an OS-level symlink such
/// as macOS `/tmp -> /private/tmp`, which is legitimate. A symlinked directory
/// at or below `project_root` is refused because a checked-in link could
/// redirect a write outside the repository.
pub fn ensure_parent_dir(path: &Path, project_root: &Path) -> io::Result<()> {
    let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    else {
        return Ok(());
    };
    let canonical_root = fs::canonicalize(project_root)?;
    let mut current = if parent.is_absolute() {
        PathBuf::new()
    } else {
        std::env::current_dir()?
    };
    for component in parent.components() {
        match component {
            Component::Prefix(_) | Component::RootDir => current.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                current.pop();
            }
            Component::Normal(name) => {
                let candidate = current.join(name);
                match fs::symlink_metadata(&candidate) {
                    Ok(metadata) if metadata.file_type().is_symlink() => {
                        let entry = fs::canonicalize(&current)?.join(name);
                        if entry.starts_with(&canonical_root) {
                            return Err(symlink_parent_error(&candidate));
                        }
                        let resolved = fs::canonicalize(&candidate)
                            .map_err(|_| symlink_parent_error(&candidate))?;
                        if !fs::metadata(&resolved)?.is_dir() {
                            return Err(not_directory_error(&candidate));
                        }
                        current = resolved;
                    }
                    Ok(metadata) if metadata.is_dir() => current = candidate,
                    Ok(_) => return Err(not_directory_error(&candidate)),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {
                        fs::create_dir(&candidate)?;
                        current = candidate;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}

fn symlink_parent_error(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "refusing to write through symlink directory `{}`",
            path.display()
        ),
    )
}

fn not_directory_error(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("output parent `{}` is not a directory", path.display()),
    )
}

fn reject_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("refusing to write through symlink `{}`", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}
