// This file is part of the uutils acl package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

//! The extended attributes the kernel stores POSIX ACLs in, shared by the utilities

pub const ACL_ACCESS_XATTR: &str = "system.posix_acl_access";
pub const ACL_DEFAULT_XATTR: &str = "system.posix_acl_default";
const ACL_XATTR_VERSION: u32 = 2;

pub const ACL_USER_OBJ: u16 = 0x01;
pub const ACL_USER: u16 = 0x02;
pub const ACL_GROUP_OBJ: u16 = 0x04;
pub const ACL_GROUP: u16 = 0x08;
pub const ACL_MASK: u16 = 0x10;
pub const ACL_OTHER: u16 = 0x20;
/// The id of the entries that do not name a user or a group
pub const NO_ID: u32 = u32::MAX;

/// The error of a missing attribute
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const NO_ATTRIBUTE: i32 = libc::ENODATA;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const NO_ATTRIBUTE: i32 = libc::ENOATTR;

/// One entry of a POSIX ACL
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub tag: u16,
    pub perm: u16,
    pub id: u32,
}

/// Decodes an ACL attribute: a little endian version 2 header, then 8 byte
/// entries of tag, permissions and id.
pub fn parse_xattr(value: &[u8]) -> Option<Vec<Entry>> {
    let (header, entries) = value.split_at_checked(4)?;
    if u32::from_le_bytes(header.try_into().ok()?) != ACL_XATTR_VERSION || entries.len() % 8 != 0 {
        return None;
    }
    Some(
        entries
            .as_chunks::<8>()
            .0
            .iter()
            .map(|e| Entry {
                tag: u16::from_le_bytes([e[0], e[1]]),
                perm: u16::from_le_bytes([e[2], e[3]]),
                id: u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
            })
            .collect(),
    )
}

/// The reverse of [`parse_xattr`]
pub fn encode_xattr(entries: &[Entry]) -> Vec<u8> {
    let mut value = ACL_XATTR_VERSION.to_le_bytes().to_vec();
    for e in entries {
        value.extend_from_slice(&e.tag.to_le_bytes());
        value.extend_from_slice(&e.perm.to_le_bytes());
        value.extend_from_slice(&e.id.to_le_bytes());
    }
    value
}

/// The entries the permission bits of `mode` stand for, for a file without an ACL
pub fn acl_from_mode(mode: u32) -> Vec<Entry> {
    [(ACL_USER_OBJ, 6), (ACL_GROUP_OBJ, 3), (ACL_OTHER, 0)]
        .into_iter()
        .map(|(tag, shift)| Entry {
            tag,
            perm: ((mode >> shift) & 0o7) as u16,
            id: NO_ID,
        })
        .collect()
}
