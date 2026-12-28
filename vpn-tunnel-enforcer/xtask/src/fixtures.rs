use crate::{runner, workspace_root};

/// Every test owns a fresh subdirectory. Never clear a shared fixture path.
pub(crate) fn test_dir() -> runner::Scratch {
    let parent = workspace_root().unwrap().join("target/xtask/test-scratch");
    std::fs::create_dir_all(&parent).unwrap();
    runner::Scratch::in_dir(&parent).unwrap()
}

mod tests {
    #[test]
    fn simultaneous_fixtures_own_only_their_own_files() {
        let first = super::test_dir();
        let second = super::test_dir();
        let path = first.path().to_owned();
        assert_eq!(path.parent(), second.path().parent());
        std::fs::write(path.join("stage"), b"first").unwrap();
        let other = second.path().join("stage");
        std::fs::write(&other, b"second").unwrap();
        drop(first);
        assert!(!path.exists());
        assert_eq!(std::fs::read(other).unwrap(), b"second");
    }
}
