use super::*;
use std::cell::Cell;
use std::fs;
use std::path::PathBuf;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        // SAFETY: no inputs; unique directory name under the user's temp dir.
        let id = unsafe { CoCreateGuid() }.unwrap().to_u128();
        let path = std::env::temp_dir().join(format!("vpnte-export-{tag}-{id:032x}"));
        fs::create_dir_all(&path).expect("create temp export test dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn paths_are_checked_before_any_filesystem_or_provider_lookup() {
    let good = Destination::parse(Path::new(r"C:\Users\Мария П\Ключи 🔑.json")).unwrap();
    assert_eq!(good.leaf, "Ключи 🔑.json");
    for path in [
        "",
        r"relative.json",
        r"C:drive-relative",
        r"\\share\folder\out",
        r"\\?\C:\folder\file",
        r"\\.\pipe\name",
        r"C:\",
        r"C:\a\\b",
        r"C:\folder\..\.json",
        r"C:\.\a",
        r"C:\file:stream",
        r"C:\dir.\a",
        r"C:\foo \a",
        r"C:\NUL.json",
        r"C:\prn .json",
        r"C:\COM².txt",
        r"C:\Lpt9\file",
        r"C:\a/b",
        r"C:\a?b",
        "C:\\a\0b",
    ] {
        assert!(Destination::parse(Path::new(path)).is_err(), "{path:?}");
    }
    let long = format!("C:\\{}", "🔑".repeat(128));
    assert!(Destination::parse(Path::new(&long)).is_err());
}

#[test]
fn rename_record_replaces_existing_and_counts_utf16_bytes() {
    let full = r"\\?\Volume{00000000-0000-0000-0000-000000000000}\Users\ключ 🔑.json";
    let target = Rename::new(full, true).unwrap();
    // SAFETY: `Rename::new` initialized the `FILE_RENAME_INFO` header and UTF-16 buffer.
    let (flags, root, bytes, text) = unsafe {
        let info = &*target.as_ptr().cast::<FILE_RENAME_INFO>();
        let units = std::slice::from_raw_parts(
            target
                .as_ptr()
                .cast::<u8>()
                .add(RENAME_NAME_OFFSET)
                .cast::<u16>(),
            (info.FileNameLength as usize) / 2,
        );
        (
            info.Anonymous.Flags,
            info.RootDirectory,
            info.FileNameLength,
            String::from_utf16(units).unwrap(),
        )
    };
    assert_eq!(flags, 1);
    assert!(root.is_invalid());
    assert_eq!(bytes as usize, full.encode_utf16().count() * 2);
    assert_eq!(text, full);
    assert!(Rename::new("", false).is_err());
    assert!(Rename::new(&"x".repeat(32_761), false).is_err());
}

#[test]
fn create_only_rename_cannot_overwrite_a_file_that_won_the_last_race() {
    let dir = TempDir::new("last-race");
    let path = dir.0.join("export.json");
    let dest = Destination::parse(&path).unwrap();
    let parent = Parent::open(&dest, &|| false).unwrap();
    let mut stage = Stage::new(&parent, None).unwrap();
    stage.file.write_all(b"new").unwrap();
    stage.delete_on_close(false).unwrap();
    let target = Rename::new(&format!("{}{}", parent.prefix, dest.leaf), false).unwrap();
    assert!(parent.existing_target(dest.leaf).unwrap().is_none());
    fs::write(&path, b"other file").unwrap();
    assert_eq!(
        stage.publish(&target).unwrap_err().kind,
        ErrorKind::Conflict
    );
    assert_eq!(fs::read(&path).unwrap(), b"other file");
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn reparse_tag_classification_allows_cloud_files_and_rejects_symlinks() {
    // Symlinks (`0xA000000C`) and mount points / junctions (`0xA0000003`) are name surrogates.
    assert!(namespace::is_name_surrogate_reparse(0xA000_000C));
    assert!(namespace::is_name_surrogate_reparse(0xA000_0003));
    // Cloud Files / OneDrive (`0x9000001A`, `0x9000101A`), WOF (`0x80000017`), Dedup (`0x80000013`).
    assert!(!namespace::is_name_surrogate_reparse(0x9000_001A));
    assert!(!namespace::is_name_surrogate_reparse(0x9000_101A));
    assert!(!namespace::is_name_surrogate_reparse(0x8000_0017));
    assert!(!namespace::is_name_surrogate_reparse(0x8000_0013));
}

#[test]
fn remote_device_filter_blocks_network_redirectors_only() {
    assert!(namespace::is_remote_device(r"\Device\Mup\server\share"));
    assert!(namespace::is_remote_device(r"\Device\LanmanRedirector\x"));
    assert!(namespace::is_remote_device(r"\Device\WebDavRedirector\x"));
    assert!(!namespace::is_remote_device(r"\Device\HarddiskVolume3"));
    assert!(!namespace::is_remote_device(r"\Device\VeraCryptVolumeD"));
}

#[test]
fn cancelled_and_oversized_exports_do_not_open_a_path() {
    for secret in [true, false] {
        let fake = Path::new("private-fixture");
        let error = save(fake, b"never-write", secret, || true).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Cancelled);
        let error = save(fake, &vec![0; LIMIT + 1], secret, || false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Validation);
        let error = save(fake, b"never-write", secret, || false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Permission);
        assert!(error.source.is_none());
        assert!(!format!("{error:?}").contains("private-fixture"));
    }
}

#[test]
fn cancellation_is_checked_while_writing_and_after_the_last_chunk() {
    let data = vec![17; CHUNK + 4];
    for (deny, expected) in [(1, 0), (2, CHUNK), (3, data.len()), (4, data.len())] {
        let mut bytes = Vec::new();
        let calls = Cell::new(0);
        let result = emit(&mut bytes, &data, &|| {
            calls.set(calls.get() + 1);
            calls.get() == deny
        });
        assert_eq!(
            result.err().map(|e| e.kind),
            (deny <= 3).then_some(ErrorKind::Cancelled)
        );
        assert_eq!(bytes, data[..expected]);
    }
    let mut short = [0u8; 3];
    let error = emit(&mut &mut short[..], &data, &|| false).unwrap_err();
    assert_eq!(error.user_msg().key, "winnet.configExport.writeFailed");
    assert!(error.source.is_none());
}

#[test]
fn save_publishes_and_replaces_regular_files_and_refuses_directories() {
    let dir = TempDir::new("local");
    let path = dir.0.join("экспорт.json");
    let user = crate::single_instance::user_sid().expect("current user SID");

    // 1. Secret export creates a private protected DACL on NTFS.
    save(&path, b"secret-v1", true, || false).expect("initial secret export");
    assert_eq!(fs::read(&path).unwrap(), b"secret-v1");
    let dest = Destination::parse(&path).unwrap();
    let parent = Parent::open(&dest, &|| false).unwrap();
    if parent.persistent_acls {
        let file = File::open(&path).unwrap();
        Descriptor::query(handle(&file))
            .unwrap()
            .verify_file(&user)
            .expect("secret file has private 2-ACE DACL");
    }

    // 2. Confirmed overwrite replaces an existing regular file atomically.
    save(&path, b"secret-v2", true, || false).expect("overwrite with secrets");
    assert_eq!(fs::read(&path).unwrap(), b"secret-v2");
    if parent.persistent_acls {
        let file = File::open(&path).unwrap();
        Descriptor::query(handle(&file))
            .unwrap()
            .verify_file(&user)
            .expect("replaced secret file keeps private 2-ACE DACL");
    }

    // 3. Redacted export also overwrites cleanly.
    save(&path, b"redacted-v3", false, || false).expect("overwrite redacted");
    assert_eq!(fs::read(&path).unwrap(), b"redacted-v3");

    // 4. Target name occupied by a directory is rejected without touching it.
    let sub = dir.0.join("existing-dir.json");
    fs::create_dir(&sub).unwrap();
    let err = save(&sub, b"data", false, || false).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Permission);
    assert_eq!(err.user_msg().key, "winnet.configExport.unsafePath");
    assert!(sub.is_dir());

    // 5. Cancellation during staging leaves zero temporary files behind.
    {
        let mut stage = Stage::new(&parent, parent.persistent_acls.then_some(user.as_str()))
            .expect("stage file");
        let once = Cell::new(false);
        let err = emit(&mut stage.file, &vec![1; CHUNK + 1], &|| once.replace(true)).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Cancelled);
    }
    let entries: Vec<_> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries.len(), 2, "no leftover .tmp files: {entries:?}");
    assert_eq!(fs::read(&path).unwrap(), b"redacted-v3");
}

#[test]
fn staging_never_replaces_a_new_or_changed_destination() {
    for existing in [false, true] {
        let dir = TempDir::new("changed");
        let path = dir.0.join("export.json");
        if existing {
            fs::write(&path, b"original").unwrap();
        }
        let changed = Cell::new(false);
        let result = save(&path, b"ours", true, || {
            // A second writer publishes while our cancellable write is in flight.
            if !changed.get()
                && fs::read_dir(&dir.0).unwrap().any(|e| {
                    e.unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".vpnte-export-")
                })
            {
                fs::write(&path, b"somebody else's work").unwrap();
                changed.set(true);
            }
            false
        });
        assert!(changed.get(), "test reached staging");
        assert_eq!(result.unwrap_err().kind, ErrorKind::Conflict);
        assert_eq!(fs::read(&path).unwrap(), b"somebody else's work");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }
}

/// Exercise `save` all the way to its last cancellation point, not just
/// `emit` with an in-memory writer. A late cancellation must also remove
/// the synced file after the OS delete-on-close flag has been cleared.
fn check_cancelled_replacement(path: &Path) {
    let bytes = vec![7; CHUNK + 1];
    let checks = Cell::new(0);
    save(path, &bytes, true, || {
        checks.set(checks.get() + 1);
        false
    })
    .expect("confirmed replacement");
    assert_eq!(fs::read(path).unwrap(), bytes);
    let last = checks.get();
    assert!(last > 1);
    checks.set(0);
    let result = save(path, &vec![8; bytes.len()], true, || {
        checks.set(checks.get() + 1);
        checks.get() == last
    });
    assert_eq!(result.unwrap_err().kind, ErrorKind::Cancelled);
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 1);
}

#[test]
fn cancelling_a_staged_replacement_preserves_the_last_export() {
    let dir = TempDir::new("cancel-replace");
    let path = dir.0.join("экспорт.json");
    fs::write(&path, b"original").unwrap();
    check_cancelled_replacement(&path);
}

/// Native NTFS acceptance gate kept for the disposable Windows guest script.
#[test]
#[ignore = "requires a disposable native Windows VM and a private local NTFS temp directory"]
fn ntfs_publishes_privately_without_overwriting_or_leaving_cancelled_bytes() {
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;

    if !std::env::args().any(|arg| arg == "--exact") {
        eprintln!("skipped: use the isolated Windows guest runner");
        return;
    }
    assert_eq!(
        std::env::var("VPNTE_EXPORT_TEST_DISPOSABLE").as_deref(),
        Ok("1")
    );
    let user = crate::single_instance::user_sid().expect("interactive test user");
    // SAFETY: no inputs, a new name only for this private test.
    let uuid = unsafe { CoCreateGuid() }.unwrap().to_u128();
    let root = std::env::temp_dir().join(format!("vpnte-export-{uuid:032x}"));
    let security = Descriptor::private(&user).unwrap();
    // SAFETY: unique directory name with a non-inherited ACL.
    unsafe {
        CreateDirectoryW(
            &HSTRING::from(root.as_os_str()),
            Some(&security.attributes()),
        )
    }
    .expect("a new directory");
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let scratch = Scratch(root);
    let path = scratch.0.join("экспорт.json");
    save(&path, b"original", true, || false).unwrap();
    {
        let original = File::open(&path).unwrap();
        Descriptor::query(handle(&original))
            .unwrap()
            .verify_file(&user)
            .unwrap();
    }
    check_cancelled_replacement(&path);
    {
        let replaced = File::open(&path).unwrap();
        Descriptor::query(handle(&replaced))
            .unwrap()
            .verify_file(&user)
            .unwrap();
    }
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
}
