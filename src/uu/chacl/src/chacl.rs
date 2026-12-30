// This file is part of the uutils acl package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

use clap::{Arg, ArgAction, Command, crate_version};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use thiserror::Error;
use uu_acl_xattr::{
    ACL_ACCESS_XATTR, ACL_DEFAULT_XATTR, ACL_GROUP, ACL_GROUP_OBJ, ACL_MASK, ACL_OTHER, ACL_USER,
    ACL_USER_OBJ, Entry, NO_ATTRIBUTE, NO_ID, acl_from_mode, encode_xattr, parse_xattr,
};
use uucore::error::{ExitCode, UResult};
use uzers::{get_group_by_gid, get_group_by_name, get_user_by_name, get_user_by_uid};

const USAGE: &str = "Usage:
\tchacl acl pathname...
\tchacl -b acl dacl pathname...
\tchacl -d dacl pathname...
\tchacl -R pathname...
\tchacl -D pathname...
\tchacl -B pathname...
\tchacl -l pathname...\t[not IRIX compatible]
\tchacl -r pathname...\t[not IRIX compatible]";

/// The text of an I/O error without the " (os error N)" suffix
fn errno_text(err: &std::io::Error) -> String {
    let text = err.to_string();
    match text.find(" (os error") {
        Some(pos) => text[..pos].to_string(),
        None => text,
    }
}

#[derive(Debug, Error)]
enum ChaclError {
    #[error("cannot get {what} ACL on '{path}': {}", errno_text(.source))]
    Get {
        what: &'static str,
        path: String,
        source: std::io::Error,
    },
    #[error("cannot set {what} acl on \"{path}\": {}", errno_text(.source))]
    Set {
        what: &'static str,
        path: String,
        source: std::io::Error,
    },
    #[error("error removing {what} acl on \"{path}\": {}", errno_text(.source))]
    Remove {
        what: &'static str,
        path: String,
        source: std::io::Error,
    },
    #[error("opendir failed: {}", errno_text(.0))]
    Opendir(std::io::Error),
    #[error("{0} - Invalid argument")]
    InvalidText(String),
    #[error("access ACL '{text}': {problem} at entry {at}")]
    Check {
        text: String,
        problem: &'static str,
        at: usize,
    },
}

/// Parses an ACL in the short ("u::rwx,u:bob:r--") or long text form
fn parse_acl(text: &str) -> Option<Vec<Entry>> {
    let mut acl = Vec::new();
    for entry in text.split([',', '\n']) {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let parts: Vec<&str> = entry.split(':').collect();
        let [kind, qualifier, perms] = parts.as_slice() else {
            return None;
        };
        let (tag, id) = match (*kind, qualifier.is_empty()) {
            ("u" | "user", true) => (ACL_USER_OBJ, NO_ID),
            ("g" | "group", true) => (ACL_GROUP_OBJ, NO_ID),
            ("m" | "mask", true) => (ACL_MASK, NO_ID),
            ("o" | "other", true) => (ACL_OTHER, NO_ID),
            ("u" | "user", false) => (
                ACL_USER,
                qualifier
                    .parse()
                    .ok()
                    .or_else(|| get_user_by_name(qualifier).map(|u| u.uid()))?,
            ),
            ("g" | "group", false) => (
                ACL_GROUP,
                qualifier
                    .parse()
                    .ok()
                    .or_else(|| get_group_by_name(qualifier).map(|g| g.gid()))?,
            ),
            _ => return None,
        };
        let mut perm = 0;
        if perms.len() > 3 {
            return None;
        }
        for c in perms.chars() {
            perm |= match c {
                'r' => 4,
                'w' => 2,
                'x' => 1,
                '-' => 0,
                _ => return None,
            };
        }
        acl.push(Entry { tag, perm, id });
    }
    acl.sort_by_key(|e| (e.tag, e.id));
    Some(acl)
}

/// Checks that an ACL is complete like acl_check(): the owner, the group and
/// others, and a mask when there are named entries. Returns the position of
/// the first entry that is out of place.
fn check_acl(acl: &[Entry]) -> Result<(), (usize, bool)> {
    let named = acl.iter().any(|e| matches!(e.tag, ACL_USER | ACL_GROUP));
    // the tags have to come in this order
    let order = [
        ACL_USER_OBJ,
        ACL_USER,
        ACL_GROUP_OBJ,
        ACL_GROUP,
        ACL_MASK,
        ACL_OTHER,
    ];
    let required = |tag: u16| match tag {
        ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER => true,
        ACL_MASK => named,
        _ => false,
    };
    let mut position = 0;
    for (index, entry) in acl.iter().enumerate() {
        if index > 0 {
            let previous = &acl[index - 1];
            if previous.tag == entry.tag && (previous.id == entry.id) {
                return Err((index, true));
            }
        }
        while position < order.len() && order[position] != entry.tag {
            if required(order[position]) {
                return Err((index, false));
            }
            position += 1;
        }
        if position == order.len() {
            return Err((index, false));
        }
        if !matches!(entry.tag, ACL_USER | ACL_GROUP) {
            position += 1;
        }
    }
    if order[position.min(order.len())..]
        .iter()
        .any(|&t| required(t))
    {
        return Err((acl.len(), false));
    }
    Ok(())
}

fn name(entry: &Entry) -> String {
    match entry.tag {
        ACL_USER => get_user_by_uid(entry.id).map_or_else(
            || entry.id.to_string(),
            |u| u.name().to_string_lossy().into_owned(),
        ),
        _ => get_group_by_gid(entry.id).map_or_else(
            || entry.id.to_string(),
            |g| g.name().to_string_lossy().into_owned(),
        ),
    }
}

/// The short text form: u::rw-,u:nobody:r--,g::r--,m::rw-,o::---
fn acl_text(acl: &[Entry]) -> String {
    acl.iter()
        .filter_map(|e| {
            let perm = format!(
                "{}{}{}",
                if e.perm & 4 != 0 { 'r' } else { '-' },
                if e.perm & 2 != 0 { 'w' } else { '-' },
                if e.perm & 1 != 0 { 'x' } else { '-' }
            );
            Some(match e.tag {
                ACL_USER_OBJ => format!("u::{perm}"),
                ACL_USER => format!("u:{}:{perm}", name(e)),
                ACL_GROUP_OBJ => format!("g::{perm}"),
                ACL_GROUP => format!("g:{}:{perm}", name(e)),
                ACL_MASK => format!("m::{perm}"),
                ACL_OTHER => format!("o::{perm}"),
                _ => return None,
            })
        })
        .collect::<Vec<_>>()
        .join(",")
}

fn read_acl(path: &str, name: &str, what: &'static str) -> Result<Option<Vec<Entry>>, ChaclError> {
    let fail = |source| ChaclError::Get {
        what,
        path: path.to_string(),
        source,
    };
    match xattr::get_deref(path, name) {
        Ok(Some(value)) => parse_xattr(&value)
            .map(Some)
            .ok_or_else(|| fail(std::io::Error::from_raw_os_error(libc::EINVAL))),
        Ok(None) => Ok(None),
        Err(e) if e.raw_os_error() == Some(NO_ATTRIBUTE) => Ok(None),
        Err(e) => Err(fail(e)),
    }
}

fn list(path: &str) -> Result<(), ChaclError> {
    let metadata = fs::metadata(path).map_err(|source| ChaclError::Get {
        what: "access",
        path: path.to_string(),
        source,
    })?;
    let access = read_acl(path, ACL_ACCESS_XATTR, "access")?
        .unwrap_or_else(|| acl_from_mode(metadata.permissions().mode()));
    let mut line = format!("{path} [{}", acl_text(&access));
    if metadata.is_dir()
        && let Some(default) = read_acl(path, ACL_DEFAULT_XATTR, "default")?
        && !default.is_empty()
    {
        line.push('/');
        line.push_str(&acl_text(&default));
    }
    line.push(']');
    // a closed pipe is not an error worth reporting
    let _ = writeln!(std::io::stdout(), "{line}");
    Ok(())
}

fn remove_attribute(path: &str, name: &str, what: &'static str) -> Result<(), ChaclError> {
    match xattr::remove_deref(path, name) {
        Ok(()) => Ok(()),
        Err(e) if e.raw_os_error() == Some(NO_ATTRIBUTE) => Ok(()),
        Err(source) => Err(ChaclError::Remove {
            what,
            path: path.to_string(),
            source,
        }),
    }
}

fn set_access(path: &str, acl: &[Entry]) -> Result<(), ChaclError> {
    let fail = |source| ChaclError::Set {
        what: "access",
        path: path.to_string(),
        source,
    };
    if acl
        .iter()
        .all(|e| matches!(e.tag, ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER))
    {
        // Only the permission bits: no attribute is needed
        let mode = fs::metadata(path).map_err(fail)?.permissions().mode();
        let bits = acl.iter().fold(0u32, |bits, e| {
            bits | match e.tag {
                ACL_USER_OBJ => u32::from(e.perm) << 6,
                ACL_GROUP_OBJ => u32::from(e.perm) << 3,
                _ => u32::from(e.perm),
            }
        });
        fs::set_permissions(path, fs::Permissions::from_mode((mode & !0o777) | bits))
            .map_err(fail)?;
        return remove_attribute(path, ACL_ACCESS_XATTR, "access");
    }
    xattr::set_deref(path, ACL_ACCESS_XATTR, &encode_xattr(acl)).map_err(fail)
}

fn set_default(path: &str, acl: &[Entry]) -> Result<(), ChaclError> {
    xattr::set_deref(path, ACL_DEFAULT_XATTR, &encode_xattr(acl)).map_err(|source| {
        ChaclError::Set {
            what: "default",
            path: path.to_string(),
            source,
        }
    })
}

fn parse_checked(text: &str) -> Result<Vec<Entry>, ChaclError> {
    let acl = parse_acl(text).ok_or_else(|| ChaclError::InvalidText(text.to_string()))?;
    check_acl(&acl).map_err(|(at, duplicate)| ChaclError::Check {
        text: text.to_string(),
        problem: if duplicate {
            "Multiple entries of same type"
        } else {
            "Missing or wrong entry"
        },
        at,
    })?;
    Ok(acl)
}

enum Action {
    Set {
        access: Option<Vec<Entry>>,
        default: Option<Vec<Entry>>,
    },
    RemoveAccess,
    RemoveDefault,
    RemoveAll,
    List,
    SetRecursive(Vec<Entry>),
}

fn set_both(
    path: &str,
    access: Option<&[Entry]>,
    default: Option<&[Entry]>,
) -> Result<(), ChaclError> {
    if let Some(access) = access {
        set_access(path, access)?;
    }
    if let Some(default) = default {
        set_default(path, default)?;
    }
    Ok(())
}

fn remove_access(path: &str) -> Result<(), ChaclError> {
    let metadata = fs::metadata(path).map_err(|source| ChaclError::Remove {
        what: "access",
        path: path.to_string(),
        source,
    })?;
    // the permission bits stay, with the group entry of the ACL
    let acl = read_acl(path, ACL_ACCESS_XATTR, "access")?
        .unwrap_or_else(|| acl_from_mode(metadata.permissions().mode()));
    let base: Vec<Entry> = acl
        .into_iter()
        .filter(|e| matches!(e.tag, ACL_USER_OBJ | ACL_GROUP_OBJ | ACL_OTHER))
        .collect();
    set_access(path, &base)
}

/// Runs the action on a path and returns the number of failures; each one is
/// reported, and the work goes on after it, like the reference does.
fn run(action: &Action, path: &str) -> u32 {
    let mut errors = 0;
    let mut report = |result: Result<(), ChaclError>| {
        if let Err(error) = result {
            eprintln!("chacl: {error}");
            errors += 1;
        }
    };
    match action {
        Action::Set { access, default } => {
            report(set_both(path, access.as_deref(), default.as_deref()));
        }
        Action::RemoveAccess => report(remove_access(path)),
        Action::RemoveDefault => {
            report(remove_attribute(path, ACL_DEFAULT_XATTR, "default"));
        }
        Action::RemoveAll => {
            report(remove_access(path));
            report(remove_attribute(path, ACL_DEFAULT_XATTR, "default"));
        }
        Action::List => report(list(path)),
        Action::SetRecursive(acl) => {
            report(set_access(path, acl));
            // a link given on the command line is followed
            if fs::metadata(path).is_ok_and(|m| m.is_dir()) {
                match fs::read_dir(path) {
                    Err(e) => report(Err(ChaclError::Opendir(e))),
                    Ok(entries) => {
                        let mut children: Vec<_> = entries.flatten().map(|e| e.path()).collect();
                        children.sort();
                        for child in children {
                            // symbolic links met on the way are not followed
                            if fs::symlink_metadata(&child)
                                .is_ok_and(|m| m.file_type().is_symlink())
                            {
                                continue;
                            }
                            errors += run(action, &child.to_string_lossy());
                        }
                    }
                }
            }
        }
    }
    errors
}

fn usage_error() -> Box<dyn uucore::error::UError> {
    eprintln!("{USAGE}");
    ExitCode::new(1)
}

#[uucore::main]
pub fn uumain(args: impl uucore::Args) -> UResult<()> {
    let args: Vec<String> = args
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    let Some(first) = args.first() else {
        return Err(usage_error());
    };

    // The reference does not use getopt for its single option: the first
    // argument selects the action and the rest are its operands
    let (action, paths): (Action, &[String]) = match first.as_str() {
        "--help" | "-h" if args.len() == 1 => {
            uu_app().print_help()?;
            return Ok(());
        }
        "--version" | "-V" if args.len() == 1 => {
            writeln!(std::io::stdout(), "chacl {}", crate_version!())?;
            return Ok(());
        }
        "-b" if args.len() > 3 => (parse_pair(&args[1], &args[2])?, &args[3..]),
        "-d" if args.len() > 2 => (
            Action::Set {
                access: None,
                default: Some(checked(&args[1])?),
            },
            &args[2..],
        ),
        "-r" if args.len() > 2 => (Action::SetRecursive(checked(&args[1])?), &args[2..]),
        "-R" if args.len() > 1 => (Action::RemoveAccess, &args[1..]),
        "-D" if args.len() > 1 => (Action::RemoveDefault, &args[1..]),
        "-B" if args.len() > 1 => (Action::RemoveAll, &args[1..]),
        "-l" if args.len() > 1 => (Action::List, &args[1..]),
        option if option.starts_with('-') && option.len() > 1 => {
            if !matches!(option, "-b" | "-d" | "-r" | "-R" | "-D" | "-B" | "-l") {
                eprintln!("chacl: invalid option -- '{}'", &option[1..]);
            }
            return Err(usage_error());
        }
        _ if args.len() > 1 => (
            Action::Set {
                access: Some(checked(first)?),
                default: None,
            },
            &args[1..],
        ),
        _ => return Err(usage_error()),
    };

    let mut status = 0;
    for path in paths {
        status += run(&action, path);
    }
    if status != 0 {
        // the status is a single byte: 256 failures must not look like success
        return Err(ExitCode::new(i32::from(
            u8::try_from(status).unwrap_or(u8::MAX),
        )));
    }
    Ok(())
}

fn checked(text: &str) -> UResult<Vec<Entry>> {
    parse_checked(text).map_err(|error| {
        eprintln!("chacl: {error}");
        ExitCode::new(1)
    })
}

fn parse_pair(access: &str, default: &str) -> UResult<Action> {
    Ok(Action::Set {
        access: Some(checked(access)?),
        default: Some(checked(default)?),
    })
}

pub fn uu_app() -> Command {
    Command::new(uucore::util_name())
        .version(crate_version!())
        .about("Change the access control list of a file or directory")
        // the same forms as the usage error, aligned under clap's "Usage: "
        .override_usage(
            USAGE
                .trim_start_matches("Usage:\n\t")
                .replace("\n\t", "\n       "),
        )
        .arg(
            Arg::new("args")
                .value_name("ARGS")
                .num_args(0..)
                .action(ArgAction::Append)
                .help("An option followed by its operands, or an ACL and pathnames"),
        )
}
