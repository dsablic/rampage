#[cfg(unix)]
mod platform {
    use std::fs::{File, Metadata};
    use std::os::unix::fs::{FileExt, MetadataExt};
    use std::path::{Path, PathBuf};

    use rustix::fs::{Mode, OFlags};

    use crate::ApiError;

    fn invalid(message: &str) -> ApiError {
        ApiError::Invalid(message.to_owned())
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Stamp(u64, u64, u64, i64, i64, i64, i64);

    fn stamp(metadata: &Metadata) -> Result<Stamp, ApiError> {
        if !metadata.is_file() {
            return Err(invalid("file-range input must be a regular file"));
        }
        Ok(Stamp(
            metadata.dev(),
            metadata.ino(),
            metadata.len(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ))
    }

    pub(crate) struct RangeSource {
        file: File,
        path: PathBuf,
        stamp: Stamp,
        offset: u64,
        length: usize,
    }

    /// Why a link at `path` was not opened, naming the file to pass instead: byte-range reads never follow a link,
    /// whose target could change between the check and the read.
    fn symlink_refusal(path: &Path) -> Option<String> {
        let target = std::fs::read_link(path).ok()?;
        let resolved = path.canonicalize().ok();
        Some(match resolved {
            Some(resolved) => format!(
                "{} is a symbolic link to {}; byte-range tools do not follow links: pass the file itself, {}",
                path.display(),
                target.display(),
                resolved.display()
            ),
            None => format!(
                "{} is a symbolic link to {}, which does not resolve to a file here (a link extracted from an image \
                 may point at a path inside it); byte-range tools do not follow links",
                path.display(),
                target.display()
            ),
        })
    }

    impl RangeSource {
        pub(crate) fn open(path: &Path, offset: u64, length: usize) -> Result<Self, ApiError> {
            Self::open_sized(path, offset, |_| Ok(length))
        }

        /// [`Self::open`] with the length chosen from the regular file's size, observed on the open descriptor.
        pub(crate) fn open_sized(
            path: &Path,
            offset: u64,
            length: impl FnOnce(u64) -> Result<usize, ApiError>,
        ) -> Result<Self, ApiError> {
            let descriptor = rustix::fs::open(
                path,
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
                Mode::empty(),
            )
            .map_err(|error| match symlink_refusal(path) {
                Some(refusal) => ApiError::Invalid(refusal),
                None => ApiError::Unavailable(format!("file-range source open: {error}")),
            })?;
            let file = File::from(descriptor);
            let metadata = file.metadata().map_err(io_error)?;
            let stamp = stamp(&metadata)?;
            let length = length(metadata.len())?;
            if offset.checked_add(length as u64).is_none_or(|end| end > metadata.len()) {
                return Err(ApiError::Invalid(super::outside(offset, length as u64, metadata.len())));
            }
            let source = Self { file, path: path.to_owned(), stamp, offset, length };
            source.revalidate()?;
            Ok(source)
        }

        pub(crate) fn read(&self) -> Result<Vec<u8>, ApiError> {
            let mut bytes = Vec::new();
            bytes.try_reserve_exact(self.length).map_err(|_| invalid("file-range input allocation failed"))?;
            bytes.resize(self.length, 0);
            self.file.read_exact_at(&mut bytes, self.offset).map_err(io_error)?;
            Ok(bytes)
        }

        pub(crate) fn revalidate(&self) -> Result<(), ApiError> {
            let descriptor = stamp(&self.file.metadata().map_err(io_error)?)?;
            let pathname = stamp(&std::fs::symlink_metadata(&self.path).map_err(io_error)?)?;
            if descriptor != self.stamp || pathname != self.stamp {
                return Err(invalid("file-range source changed or was replaced during observation"));
            }
            Ok(())
        }

        pub(crate) fn size(&self) -> u64 {
            self.stamp.2
        }
    }

    fn io_error(error: std::io::Error) -> ApiError {
        ApiError::Unavailable(format!("file-range source I/O: {error}"))
    }
}

/// The refusal of a range that does not lie inside a file of `size` bytes: the range asked for, the file's size and
/// the longest length that fits at `offset`.
pub(crate) fn outside(offset: u64, length: u64, size: u64) -> String {
    let asked = match offset.checked_add(length) {
        Some(end) => format!("{offset:#x}..{end:#x} (offset {offset}, length {length})"),
        None => format!("at offset {offset} with length {length}"),
    };
    let fix = match size.checked_sub(offset) {
        Some(0) | None => format!("offset must be below {size}"),
        Some(rest) => format!("at offset {offset} the length can be at most {rest}"),
    };
    format!("file range {asked} is outside the file, which holds {size} bytes ({size:#x}); {fix}")
}

#[cfg(not(unix))]
mod platform {
    use crate::ApiError;
    use std::path::Path;
    pub(crate) struct RangeSource;
    impl RangeSource {
        pub(crate) fn open(_: &Path, _: u64, _: usize) -> Result<Self, ApiError> {
            Err(ApiError::Unavailable("file ranges require Unix regular-file source checks".into()))
        }
        pub(crate) fn open_sized(
            _: &Path,
            _: u64,
            _: impl FnOnce(u64) -> Result<usize, ApiError>,
        ) -> Result<Self, ApiError> {
            Err(ApiError::Unavailable("file ranges require Unix regular-file source checks".into()))
        }
        pub(crate) fn read(&self) -> Result<Vec<u8>, ApiError> {
            unreachable!()
        }
        pub(crate) fn revalidate(&self) -> Result<(), ApiError> {
            unreachable!()
        }
        pub(crate) fn size(&self) -> u64 {
            unreachable!()
        }
    }
}

pub(crate) use platform::RangeSource;

#[cfg(all(test, unix))]
mod tests {
    /// Field gap: `file_layout` on a firmware link extracted from an image said only "Too many levels of
    /// symbolic links (os error 62)".
    #[test]
    fn a_link_is_refused_with_the_file_to_pass() {
        let root = std::env::temp_dir().join(format!("rampage-range-link-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("firmware_14.bin"), [1, 2, 3, 4]).unwrap();
        let link = root.join("firmware.bin");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("firmware_14.bin", &link).unwrap();
        let Err(error) = super::RangeSource::open(&link, 0, 4) else { panic!("a link opened") };
        let text = error.to_string();
        assert!(
            text.contains("is a symbolic link to firmware_14.bin") && text.contains("pass the file itself"),
            "{text}"
        );
        assert!(text.contains(&root.canonicalize().unwrap().join("firmware_14.bin").display().to_string()), "{text}");
        let dangling = root.join("dangling.bin");
        let _ = std::fs::remove_file(&dangling);
        std::os::unix::fs::symlink("/opt/app/missing.bin", &dangling).unwrap();
        let Err(error) = super::RangeSource::open(&dangling, 0, 4) else { panic!("a dangling link opened") };
        assert!(error.to_string().contains("does not resolve"), "{error}");
        let _ = std::fs::remove_dir_all(&root);
    }
}
