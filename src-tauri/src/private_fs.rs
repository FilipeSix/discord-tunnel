use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
};

pub fn create_private_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    fs::create_dir_all(path)
}

pub fn private_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(path)?;
        if !file.metadata()?.is_file() {
            return Err(io::Error::other("Expected a regular file"));
        }
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.set_len(0)?;
        Ok(file)
    }
    #[cfg(not(unix))]
    opts.truncate(true).open(path)
}

pub fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> io::Result<()> {
    private_file(path)?.write_all(contents.as_ref())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    #[test]
    fn private_files_are_owner_only_and_reject_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("config.json");
        write_private(&path, "secret").unwrap();
        assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
        let link = root.path().join("link");
        symlink(&path, &link).unwrap();
        assert!(write_private(&link, "overwrite").is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "secret");
    }
}
