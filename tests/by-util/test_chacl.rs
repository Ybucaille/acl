// This file is part of the uutils acl package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

use uutests::new_ucmd;

#[test]
fn test_invalid_arg() {
    new_ucmd!().arg("--definitely-invalid").fails().code_is(1);
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use uutests::util::TestScenario;
    use uutests::{at_and_ucmd, new_ucmd, util_name};

    #[test]
    fn test_no_args_prints_usage() {
        new_ucmd!().fails().code_is(1).stderr_contains("Usage:");
    }

    const ACCESS: &str = "system.posix_acl_access";
    const DEFAULT: &str = "system.posix_acl_default";
    const NO_ID: u32 = u32::MAX;

    /// u::rw-,u:0:r--,g::r--,m::r--,o::---
    const NAMED: &[(u16, u16, u32)] = &[
        (0x01, 6, NO_ID),
        (0x02, 4, 0),
        (0x04, 4, NO_ID),
        (0x10, 4, NO_ID),
        (0x20, 0, NO_ID),
    ];
    const NAMED_TEXT: &str = "u::rw-,u:0:r--,g::r--,m::r--,o::---";

    fn value(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, perm, id) in entries {
            value.extend_from_slice(&tag.to_le_bytes());
            value.extend_from_slice(&perm.to_le_bytes());
            value.extend_from_slice(&id.to_le_bytes());
        }
        value
    }

    fn attribute(path: &Path, name: &str) -> Option<Vec<u8>> {
        xattr::get(path, name).unwrap()
    }

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// Gives `path` the named ACL; false when the file system has no ACL support
    fn set_named(path: &Path, name: &str) -> bool {
        xattr::set(path, name, &value(NAMED)).is_ok()
    }

    #[test]
    fn test_set_and_list() {
        let scene = TestScenario::new(util_name!());
        let at = &scene.fixtures;
        at.touch("f");
        if !set_named(&at.plus("f"), ACCESS) {
            return;
        }
        xattr::remove(at.plus("f"), ACCESS).unwrap();

        scene.ucmd().args(&[NAMED_TEXT, "f"]).succeeds().no_output();
        assert_eq!(attribute(&at.plus("f"), ACCESS), Some(value(NAMED)));
        let user = uucore::entries::uid2usr(0).unwrap();
        scene
            .ucmd()
            .args(&["-l", "f"])
            .succeeds()
            .stdout_is(format!("f [u::rw-,u:{user}:r--,g::r--,m::r--,o::---]\n"));
    }

    #[test]
    fn test_set_access_and_default() {
        let scene = TestScenario::new(util_name!());
        let at = &scene.fixtures;
        at.mkdir("d");
        if !set_named(&at.plus("d"), DEFAULT) {
            return;
        }
        xattr::remove(at.plus("d"), DEFAULT).unwrap();

        scene
            .ucmd()
            .args(&["-b", NAMED_TEXT, NAMED_TEXT, "d"])
            .succeeds();
        assert_eq!(attribute(&at.plus("d"), ACCESS), Some(value(NAMED)));
        assert_eq!(attribute(&at.plus("d"), DEFAULT), Some(value(NAMED)));
    }

    #[test]
    fn test_set_default_only() {
        let scene = TestScenario::new(util_name!());
        let at = &scene.fixtures;
        at.mkdir("d");
        if !set_named(&at.plus("d"), DEFAULT) {
            return;
        }
        xattr::remove(at.plus("d"), DEFAULT).unwrap();

        scene.ucmd().args(&["-d", NAMED_TEXT, "d"]).succeeds();
        assert_eq!(attribute(&at.plus("d"), DEFAULT), Some(value(NAMED)));
        assert_eq!(attribute(&at.plus("d"), ACCESS), None);
    }

    #[test]
    fn test_set_recursive() {
        let scene = TestScenario::new(util_name!());
        let at = &scene.fixtures;
        at.mkdir("d");
        at.mkdir("d/sub");
        at.touch("d/sub/f");
        at.touch("outside");
        at.symlink_file(at.plus_as_string("outside"), "d/link");
        if !set_named(&at.plus("outside"), ACCESS) {
            return;
        }
        xattr::remove(at.plus("outside"), ACCESS).unwrap();

        // the directories stay searchable so the walk can go on
        let text = "u::rwx,u:0:r--,g::r--,m::r--,o::---";
        let expected = value(&[
            (0x01, 7, NO_ID),
            (0x02, 4, 0),
            (0x04, 4, NO_ID),
            (0x10, 4, NO_ID),
            (0x20, 0, NO_ID),
        ]);
        scene.ucmd().args(&["-r", text, "d"]).succeeds();
        for path in ["d", "d/sub", "d/sub/f"] {
            assert_eq!(attribute(&at.plus(path), ACCESS), Some(expected.clone()));
        }
        assert_eq!(attribute(&at.plus("outside"), ACCESS), None);
    }

    #[test]
    fn test_remove_access_acl() {
        let scene = TestScenario::new(util_name!());
        let at = &scene.fixtures;
        at.mkdir("d");
        if !set_named(&at.plus("d"), ACCESS) || !set_named(&at.plus("d"), DEFAULT) {
            return;
        }

        scene.ucmd().args(&["-R", "d"]).succeeds();
        assert_eq!(attribute(&at.plus("d"), ACCESS), None);
        assert_eq!(attribute(&at.plus("d"), DEFAULT), Some(value(NAMED)));
        assert_eq!(mode(&at.plus("d")), 0o640);
    }

    #[test]
    fn test_remove_default_acl() {
        let scene = TestScenario::new(util_name!());
        let at = &scene.fixtures;
        at.mkdir("d");
        if !set_named(&at.plus("d"), ACCESS) || !set_named(&at.plus("d"), DEFAULT) {
            return;
        }

        scene.ucmd().args(&["-D", "d"]).succeeds();
        assert_eq!(attribute(&at.plus("d"), ACCESS), Some(value(NAMED)));
        assert_eq!(attribute(&at.plus("d"), DEFAULT), None);
    }

    #[test]
    fn test_remove_both_acls() {
        let scene = TestScenario::new(util_name!());
        let at = &scene.fixtures;
        at.mkdir("d");
        if !set_named(&at.plus("d"), ACCESS) || !set_named(&at.plus("d"), DEFAULT) {
            return;
        }

        scene.ucmd().args(&["-B", "d"]).succeeds();
        assert_eq!(attribute(&at.plus("d"), ACCESS), None);
        assert_eq!(attribute(&at.plus("d"), DEFAULT), None);
        assert_eq!(mode(&at.plus("d")), 0o640);
    }

    #[test]
    fn test_invalid_text() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-,g::r--,o::rwxx", "f"])
            .fails()
            .code_is(1)
            .stderr_contains("- Invalid argument");
    }

    #[test]
    fn test_octal_permissions_rejected() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-,g::r--,o::6", "f"]).fails().code_is(1);
    }

    #[test]
    fn test_duplicate_entry() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-,g::r--,o::r--,g::r--", "f"])
            .fails()
            .code_is(1)
            .stderr_contains("Multiple entries of same type at entry 2");
    }

    #[test]
    fn test_missing_entry() {
        let (at, mut ucmd) = at_and_ucmd!();
        at.touch("f");
        ucmd.args(&["u::rw-", "f"])
            .fails()
            .code_is(1)
            .stderr_contains("Missing or wrong entry at entry 1");
    }

    #[test]
    fn test_missing_file() {
        new_ucmd!()
            .args(&["u::rw-,g::r--,o::r--", "nosuch"])
            .fails()
            .code_is(1)
            .stderr_contains("cannot set access acl on \"nosuch\"");
    }
}

#[cfg(target_os = "linux")]
mod errors {
    use uutests::new_ucmd;

    #[test]
    fn test_exit_code_counts_errors() {
        new_ucmd!()
            .args(&["-l", "n1", "n2", "n3"])
            .fails()
            .code_is(3);
    }

    #[test]
    fn test_exit_code_is_capped_at_255() {
        let paths: Vec<String> = (0..256).map(|i| format!("n{i}")).collect();
        new_ucmd!().arg("-l").args(&paths).fails().code_is(255);
    }

    #[test]
    fn test_remove_all_tries_both() {
        new_ucmd!().args(&["-B", "nosuch"]).fails().code_is(2);
    }

    #[test]
    fn test_remove_default_message() {
        new_ucmd!()
            .args(&["-D", "nosuch"])
            .fails()
            .stderr_contains("error removing default acl on \"nosuch\"");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn test_names_that_are_not_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::PermissionsExt;
    use uutests::util::TestScenario;
    use uutests::util_name;

    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir("d");
    let raw = OsStr::from_bytes(b"f\xff");
    // what a lossy conversion of the name above gives
    let lossy = OsStr::new("f\u{fffd}");
    let dir = at.plus("d");
    let mode = |name: &OsStr| {
        let metadata = std::fs::metadata(dir.join(name)).unwrap();
        metadata.permissions().mode() & 0o777
    };
    for name in [raw, lossy] {
        std::fs::write(dir.join(name), "").unwrap();
        std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    // on the command line
    scene
        .ucmd()
        .arg("u::rw-,g::r--,o::---")
        .arg(dir.join(raw))
        .succeeds();
    assert_eq!((mode(raw), mode(lossy)), (0o640, 0o600));
    let listed = scene.ucmd().arg("-l").arg(dir.join(raw)).succeeds();
    assert!(listed.stdout().ends_with(b"f\xff [u::rw-,g::r--,o::---]\n"));

    // found by a recursive walk
    scene
        .ucmd()
        .args(&["-r", "u::rwx,g::r-x,o::---", "d"])
        .succeeds();
    assert_eq!((mode(raw), mode(lossy)), (0o750, 0o750));
}
