use super::*;
use std::cell::Cell;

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
fn rename_record_is_no_clobber_and_counts_utf16_bytes() {
    let leaf = "ключ 🔑.json";
    let target = Rename::new(HANDLE::default(), leaf).unwrap();
    // SAFETY: the constructor initialized every flag bit.
    assert_eq!(unsafe { target.options.Flags }, 0);
    assert_eq!(target.bytes as usize, leaf.encode_utf16().count() * 2);
    assert_eq!(crate::win::from_wide(&target.name), leaf);
    assert!(Rename::new(HANDLE::default(), &"x".repeat(256)).is_err());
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

/// Native NTFS acceptance gate. Never run on a workstation or an existing
/// profile. The test uses a fresh private directory and a synthetic payload.
#[test]
#[ignore = "requires a disposable native Windows VM and a private local NTFS temp directory"]
fn ntfs_publishes_privately_without_overwriting_or_leaving_cancelled_bytes() {
    use std::fs;
    use std::path::PathBuf;
    use windows::Win32::Storage::FileSystem::CreateDirectoryW;

    // CI also asks for the workspace's entire ignored suite. That broad
    // selection is not authorization to exercise the disposable VM gate.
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
    let destination = Destination::parse(&root).expect("verified test parent");
    let _pin = Parent::open(&destination, &user, &|| false).expect("private local temp");
    let security = Descriptor::private(&user).unwrap();
    // SAFETY: unique, validated directory name with a non-inherited ACL.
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
            let _ = fs::remove_file(self.0.join("экспорт.json"));
            let _ = fs::remove_dir(&self.0);
        }
    }
    let scratch = Scratch(root.clone());
    let path = scratch.0.join("экспорт.json");
    save(&path, b"original", true, || false).unwrap();
    {
        let original = File::open(&path).unwrap();
        Descriptor::query(handle(&original))
            .unwrap()
            .verify_file(&user)
            .unwrap();
    }
    for secret in [true, false] {
        let error = save(&path, b"replacement", secret, || false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(error.user_msg().key, "winnet.configExport.chooseAnother");
        assert_eq!(fs::read(&path).unwrap(), b"original");
    }
    {
        let dest = Destination::parse(&path).unwrap();
        let parent = Parent::open(&dest, &user, &|| false).unwrap();
        let mut stage = Stage::new(&parent, &user).unwrap();
        let once = Cell::new(false);
        let err = emit(&mut stage.file, &vec![1; CHUNK + 1], &|| once.replace(true)).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Cancelled);
    }
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 1);
    assert_eq!(fs::read(&path).unwrap(), b"original");
}
