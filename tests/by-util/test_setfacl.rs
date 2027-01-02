// This file is part of the uutils acl package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

use std::os::unix::fs::PermissionsExt;
#[cfg(target_os = "linux")]
use uutests::util::AtPath;
use uutests::util::TestScenario;
use uutests::{new_ucmd, util_name};

const ACCESS: &str = "system.posix_acl_access";
const DEFAULT: &str = "system.posix_acl_default";

#[test]
fn test_invalid_arg() {
    new_ucmd!().arg("--definitely-invalid").fails().code_is(2);
}

#[test]
fn test_without_action_or_file_prints_the_usage() {
    new_ucmd!()
        .fails()
        .code_is(2)
        .stderr_contains("Try `setfacl --help' for more information.");
    new_ucmd!()
        .args(&["-m", "u:nobody:r"])
        .fails()
        .code_is(2)
        .stderr_contains("Usage: setfacl");
}

/// The (tag, permissions, id) triples of an ACL attribute, if there is one
fn entries(path: &std::path::Path, name: &str) -> Option<Vec<(u16, u16, u32)>> {
    let value = xattr::get(path, name).ok().flatten()?;
    Some(
        value[4..]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|e| {
                (
                    u16::from_le_bytes([e[0], e[1]]),
                    u16::from_le_bytes([e[2], e[3]]),
                    u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
                )
            })
            .collect(),
    )
}

const NO_ID: u32 = u32::MAX;

/// Sets an ACL without setfacl, so that a test is only skipped when the file
/// system has no POSIX ACL support, not when setfacl fails
#[cfg(target_os = "linux")]
fn acl_supported(at: &AtPath) -> bool {
    let mut acl = 2u32.to_le_bytes().to_vec();
    // u::rw-,u:0:r--,g::r--,m::r--,o::r--
    for (tag, perm, id) in [
        (0x01u16, 6u16, NO_ID),
        (0x02, 4, 0),
        (0x04, 4, NO_ID),
        (0x10, 4, NO_ID),
        (0x20, 4, NO_ID),
    ] {
        acl.extend_from_slice(&tag.to_le_bytes());
        acl.extend_from_slice(&perm.to_le_bytes());
        acl.extend_from_slice(&id.to_le_bytes());
    }
    at.touch("acl_probe");
    xattr::set(at.plus("acl_probe"), ACCESS, &acl).is_ok()
}

#[test]
#[cfg(target_os = "linux")]
fn test_modify_adds_entries_and_the_mask() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.touch("f");
    // 0o640: user rw-, group r--, other ---
    std::fs::set_permissions(
        at.plus("f"),
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .unwrap();

    scene.ucmd().args(&["-m", "u:0:rw,g:0:x", "f"]).succeeds();
    assert_eq!(
        entries(&at.plus("f"), ACCESS).unwrap(),
        vec![
            (0x01, 6, NO_ID),
            (0x02, 6, 0),
            (0x04, 4, NO_ID),
            (0x08, 1, 0),
            (0x10, 7, NO_ID),
            (0x20, 0, NO_ID),
        ]
    );

    // An explicit mask is kept, -x removes the named entries again
    scene.ucmd().args(&["-m", "m::r", "f"]).succeeds();
    assert_eq!(entries(&at.plus("f"), ACCESS).unwrap()[4], (0x10, 4, NO_ID));
    scene.ucmd().args(&["-x", "u:0,g:0", "f"]).succeeds();
    scene.ucmd().args(&["-b", "f"]).succeeds();
    assert!(entries(&at.plus("f"), ACCESS).is_none());
    // the permission bits follow the ACL
    assert_eq!(
        std::fs::metadata(at.plus("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
}

#[test]
#[cfg(target_os = "linux")]
fn test_no_mask_option() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.touch("f");
    std::fs::set_permissions(
        at.plus("f"),
        std::os::unix::fs::PermissionsExt::from_mode(0o640),
    )
    .unwrap();
    scene.ucmd().args(&["-n", "-m", "u:0:rwx", "f"]).succeeds();
    // a mask that is not recalculated starts from the permissions of the group
    assert_eq!(entries(&at.plus("f"), ACCESS).unwrap()[3], (0x10, 4, NO_ID));
}

#[test]
#[cfg(target_os = "linux")]
fn test_default_acl_and_removing_it() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.mkdir("d");
    scene.ucmd().args(&["-m", "d:u:0:rx", "d"]).succeeds();
    let default = entries(&at.plus("d"), DEFAULT).unwrap();
    assert!(default.contains(&(0x02, 5, 0)));
    // the base entries and the mask are added
    assert!(default.iter().any(|e| e.0 == 0x01));
    assert!(default.iter().any(|e| e.0 == 0x10));
    assert!(default.iter().any(|e| e.0 == 0x20));

    scene.ucmd().args(&["-k", "d"]).succeeds();
    assert!(entries(&at.plus("d"), DEFAULT).is_none());

    // a default ACL only makes sense on a directory
    at.touch("f");
    scene
        .ucmd()
        .args(&["-d", "-m", "u:0:r", "f"])
        .fails()
        .code_is(1)
        .stderr_contains("Only directories can have default ACLs");
}

#[test]
fn test_invalid_specs() {
    let scene = TestScenario::new(util_name!());
    scene.fixtures.touch("f");
    for (spec, message) in [
        ("x:a:r", "Option -m: Invalid argument near character 1"),
        (
            "u:nobody:z",
            "Option -m: Invalid argument near character 10",
        ),
        (
            "u:no-such-user-here:r",
            "Option -m: Invalid argument near character 3",
        ),
        ("u:nobody", "Option -m incomplete"),
    ] {
        scene
            .ucmd()
            .args(&["-m", spec, "f"])
            .fails()
            .code_is(2)
            .stderr_contains(message);
    }
}

#[test]
fn test_missing_file_is_reported_and_the_others_are_changed() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.touch("f");
    scene
        .ucmd()
        .args(&["-m", "o::rwx", "nosuch", "f"])
        .fails()
        .code_is(1)
        .stderr_contains("nosuch: No such file or directory");
    assert_eq!(
        std::fs::metadata(at.plus("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o007,
        0o7
    );
}

#[test]
#[cfg(target_os = "linux")]
fn test_recursive_skips_symlinks_unless_logical() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir("d");
    at.touch("d/x");
    at.touch("outside");
    at.symlink_file(at.plus_as_string("outside"), "d/link");
    scene.ucmd().args(&["-R", "-m", "o::rwx", "d"]).succeeds();
    let mode = |p: &str| std::fs::metadata(at.plus(p)).unwrap().permissions().mode() & 0o7;
    assert_eq!(mode("d/x"), 7);
    assert_eq!(mode("outside"), 4);
    scene
        .ucmd()
        .args(&["-R", "-L", "-m", "o::rwx", "d"])
        .succeeds();
    assert_eq!(mode("outside"), 7);
}

#[test]
#[cfg(target_os = "linux")]
fn test_unchanged_acls_and_masks_are_left_alone() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.touch("f");
    at.mkdir("d");
    scene.ucmd().args(&["-m", "u:0:rwx,m::r", "f"]).succeeds();
    // -k does not touch the access ACL, the restrictive mask stays
    let before = entries(&at.plus("f"), ACCESS).unwrap();
    scene.ucmd().args(&["-k", "f"]).succeeds();
    assert_eq!(entries(&at.plus("f"), ACCESS).unwrap(), before);

    // removing the last named entry keeps the mask
    scene.ucmd().args(&["-x", "u:0", "f"]).succeeds();
    assert!(
        entries(&at.plus("f"), ACCESS)
            .unwrap()
            .iter()
            .any(|e| e.0 == 0x10)
    );

    // an explicit default mask survives a change of the access ACL
    scene
        .ucmd()
        .args(&["-m", "d:u:0:rx,d:m::rwx", "d"])
        .succeeds();
    scene.ucmd().args(&["-m", "u:0:r", "d"]).succeeds();
    assert!(
        entries(&at.plus("d"), DEFAULT)
            .unwrap()
            .contains(&(0x10, 7, NO_ID))
    );

    // a default ACL with only the base entries is still a default ACL
    scene.ucmd().args(&["-k", "d"]).succeeds();
    scene.ucmd().args(&["-m", "d:u::rx", "d"]).succeeds();
    assert_eq!(entries(&at.plus("d"), DEFAULT).unwrap().len(), 3);
}

#[test]
#[cfg(target_os = "linux")]
fn test_remove_all_keeps_the_group_entry() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.touch("f");
    std::fs::set_permissions(at.plus("f"), std::fs::Permissions::from_mode(0o640)).unwrap();
    scene
        .ucmd()
        .args(&["-m", "u:0:rw,g::r,m::rw", "f"])
        .succeeds();
    scene.ucmd().args(&["-b", "f"]).succeeds();
    // the group keeps r--, not the permissions of the mask
    assert_eq!(
        std::fs::metadata(at.plus("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
}

#[test]
#[cfg(target_os = "linux")]
fn test_recursive_default_operations_skip_files() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.mkdir("d");
    at.touch("d/x");
    scene
        .ucmd()
        .args(&["-R", "-m", "u:0:r,d:u:0:rx", "d"])
        .succeeds();
    assert!(entries(&at.plus("d/x"), ACCESS).is_some());
    assert!(entries(&at.plus("d/x"), DEFAULT).is_none());
    assert!(entries(&at.plus("d"), DEFAULT).is_some());
}

#[test]
#[cfg(target_os = "linux")]
fn test_options_apply_in_the_order_given() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.touch("f");
    at.mkdir("d");
    scene.ucmd().args(&["-m", "u:0:r", "f"]).succeeds();
    // -b only removes what came before it
    scene.ucmd().args(&["-b", "-m", "u:0:r", "f"]).succeeds();
    assert!(entries(&at.plus("f"), ACCESS).is_some());
    scene.ucmd().args(&["-m", "u:0:r", "-b", "f"]).succeeds();
    assert!(entries(&at.plus("f"), ACCESS).is_none());

    // -d only changes the specifications after it
    scene.ucmd().args(&["-m", "u:0:r", "-d", "d"]).succeeds();
    assert!(entries(&at.plus("d"), ACCESS).is_some());
    assert!(entries(&at.plus("d"), DEFAULT).is_none());
    scene.ucmd().args(&["-d", "-m", "u:0:r", "d"]).succeeds();
    assert!(entries(&at.plus("d"), DEFAULT).is_some());
    scene
        .ucmd()
        .args(&["-d", "-m", "d:u:0:r", "d"])
        .fails()
        .code_is(2);
}

#[test]
#[cfg(target_os = "linux")]
fn test_mask_is_recalculated_without_named_entries() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.touch("f");
    std::fs::set_permissions(at.plus("f"), std::fs::Permissions::from_mode(0o640)).unwrap();
    scene
        .ucmd()
        .args(&["-m", "u:0:rwx,g::r,m::rwx", "f"])
        .succeeds();
    scene.ucmd().args(&["-x", "u:0", "f"]).succeeds();
    // the mask follows the group entry
    assert_eq!(
        std::fs::metadata(at.plus("f"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o640
    );
}

#[test]
#[cfg(target_os = "linux")]
fn test_names_that_are_not_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir("d");
    let raw = OsStr::from_bytes(b"f\xff");
    // what a lossy conversion of the name above gives
    let lossy = "f\u{fffd}";
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7;
    for dir in [at.plus(""), at.plus("d")] {
        for name in [raw, OsStr::new(lossy)] {
            std::fs::write(dir.join(name), "").unwrap();
            std::fs::set_permissions(dir.join(name), std::fs::Permissions::from_mode(0o640))
                .unwrap();
        }
    }

    // on the command line
    scene.ucmd().args(&["-m", "o::rwx"]).arg(raw).succeeds();
    assert_eq!(mode(&at.plus("").join(raw)), 7);
    assert_eq!(mode(&at.plus(lossy)), 0);

    // found by a recursive walk
    scene.ucmd().args(&["-R", "-m", "o::rwx", "d"]).succeeds();
    assert_eq!(mode(&at.plus("d").join(raw)), 7);
    assert_eq!(mode(&at.plus("d").join(lossy)), 7);
}

#[test]
#[cfg(target_os = "linux")]
fn test_conditional_execute() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    at.mkdir("d");
    at.touch("plain");
    at.touch("script");
    std::fs::set_permissions(at.plus("d"), std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::set_permissions(at.plus("plain"), std::fs::Permissions::from_mode(0o640)).unwrap();
    // one execute bit, whoever it is for, is enough
    std::fs::set_permissions(at.plus("script"), std::fs::Permissions::from_mode(0o601)).unwrap();
    scene
        .ucmd()
        .args(&["-m", "u:0:rX", "d", "plain", "script"])
        .succeeds();
    for (name, perm) in [("d", 5), ("plain", 4), ("script", 5)] {
        let acl = entries(&at.plus(name), ACCESS).unwrap();
        assert!(acl.contains(&(0x02, perm, 0)), "{name}: {acl:?}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn test_mask_option() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    if !acl_supported(at) {
        return;
    }
    // the later of --mask and -n wins
    for (name, args, mask) in [
        ("explicit", &["-m", "u:0:rwx,m::r"][..], 4),
        ("recalculated", &["--mask", "-m", "u:0:rwx,m::r"], 7),
        ("mask_last", &["-n", "--mask", "-m", "u:0:rwx"], 7),
        ("no_mask_last", &["--mask", "-n", "-m", "u:0:rwx"], 4),
    ] {
        at.touch(name);
        std::fs::set_permissions(at.plus(name), std::fs::Permissions::from_mode(0o640)).unwrap();
        scene.ucmd().args(args).arg(name).succeeds();
        let acl = entries(&at.plus(name), ACCESS).unwrap();
        assert!(acl.contains(&(0x10, mask, NO_ID)), "{name}: {acl:?}");
    }
}

#[test]
#[cfg(target_os = "linux")]
fn test_physical_walk_does_not_follow_symlinks() {
    let scene = TestScenario::new(util_name!());
    let at = &scene.fixtures;
    at.mkdir("d");
    at.touch("d/x");
    at.touch("outside");
    at.symlink_file(at.plus_as_string("outside"), "d/link");
    at.symlink_file(at.plus_as_string("outside"), "link");
    at.symlink_dir(at.plus_as_string("d"), "dirlink");
    for name in ["d/x", "outside"] {
        std::fs::set_permissions(at.plus(name), std::fs::Permissions::from_mode(0o640)).unwrap();
    }
    let mode = |p: &str| std::fs::metadata(at.plus(p)).unwrap().permissions().mode() & 0o7;

    // a link given on the command line is an error
    for args in [&["-P"][..], &["-R", "-P"], &["-L", "-P"]] {
        scene
            .ucmd()
            .args(args)
            .args(&["-m", "o::rwx", "link", "dirlink"])
            .fails()
            .code_is(1)
            .stderr_contains("link: Too many levels of symbolic links")
            .stderr_contains("dirlink: Too many levels of symbolic links");
        assert_eq!(mode("outside"), 0);
        assert_eq!(mode("d/x"), 0);
    }

    // a link met during the walk is skipped
    scene
        .ucmd()
        .args(&["-R", "-P", "-m", "o::rwx", "d"])
        .succeeds();
    assert_eq!(mode("d/x"), 7);
    assert_eq!(mode("outside"), 0);

    // -L after -P wins
    scene
        .ucmd()
        .args(&["-P", "-L", "-m", "o::rwx", "link"])
        .succeeds();
    assert_eq!(mode("outside"), 7);
}
