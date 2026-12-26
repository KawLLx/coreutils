// This file is part of the uutils coreutils package.
//
// For the full copyright and license information, please view the LICENSE
// file that was distributed with this source code.

// spell-checker:ignore DACL

//! Unix permission bits on top of Windows access control lists.
//!
//! * **owner** and **group** are the owner and the primary group of the file.
//! * **other** is every account: Everyone, Authenticated Users and Users.
//! * **SYSTEM and Administrators** play the role of root: they are not part of
//!   the mode, and their entries are left alone.
//! * **Any other account** that is listed counts towards the group bits, like
//!   the mask of a POSIX ACL: a mode never hides that somebody else has access.

use std::fs::{File, OpenOptions};
use std::io::{Error, ErrorKind, Result as IOResult};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::null_mut;

use windows_sys::Win32::Foundation::LocalFree;
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAceEx, AddAccessDeniedAceEx, AddAce,
    DACL_SECURITY_INFORMATION, EqualSid, GROUP_SECURITY_INFORMATION, GetAce, GetLengthSid,
    InitializeAcl, InitializeSecurityDescriptor, IsWellKnownSid, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED,
    SECURITY_DESCRIPTOR, SECURITY_WORLD_SID_AUTHORITY, SID, SetKernelObjectSecurity,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl, WinAuthenticatedUserSid,
    WinBuiltinAdministratorsSid, WinBuiltinUsersSid, WinCreatorOwnerRightsSid, WinLocalSystemSid,
    WinWorldSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_APPEND_DATA, FILE_ATTRIBUTE_READONLY, FILE_DELETE_CHILD, FILE_EXECUTE,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_GENERIC_EXECUTE,
    FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, READ_CONTROL, WRITE_DAC, WRITE_OWNER,
};

pub use crate::features::perm_args::{
    TraverseSymlinks, common_args, configure_symlink_and_recursion, options,
};

// Types of entries. Odd ones deny. The last two carry a condition at their end.
const ALLOWED: u8 = 0;
const DENIED: u8 = 1;
const ALLOWED_CALLBACK: u8 = 9;
const DENIED_CALLBACK: u8 = 10;

// Flags of entries.
const INHERIT_TO_ALL: u32 = 0x03;
const INHERIT_ONLY: u8 = 0x08;
const INHERITED: u8 = 0x10;

const WRITE: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA;

/// Which part of a mode an account belongs to.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Owner,
    Group,
    Other,
    System,
    Named,
}

/// The owner, group and access control list of a file, all in `descriptor`.
struct Security {
    owner: PSID,
    group: PSID,
    /// Null allows everything to everybody.
    dacl: *mut ACL,
    descriptor: PSECURITY_DESCRIPTOR,
}

impl Drop for Security {
    fn drop(&mut self) {
        // SAFETY: `GetSecurityInfo` allocated it for us to free.
        unsafe { LocalFree(self.descriptor) };
    }
}

fn check(ok: i32) -> IOResult<()> {
    if ok == 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}

fn account(ace: *mut ACCESS_ALLOWED_ACE) -> PSID {
    // SAFETY: only takes an address inside of the entry.
    unsafe { (&raw mut (*ace).SidStart).cast() }
}

impl Security {
    fn read(file: &File) -> IOResult<Self> {
        let mut security = Self {
            owner: null_mut(),
            group: null_mut(),
            dacl: null_mut(),
            descriptor: null_mut(),
        };
        // SAFETY: the handle is open and every out-pointer is valid.
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &raw mut security.owner,
                &raw mut security.group,
                &raw mut security.dacl,
                null_mut(),
                &raw mut security.descriptor,
            )
        };
        if status != 0 {
            return Err(Error::from_raw_os_error(status as i32));
        }
        let known = [ALLOWED, DENIED, ALLOWED_CALLBACK, DENIED_CALLBACK];
        // SAFETY: the header is the same in all types of entries.
        let is_known =
            |ace: *mut ACCESS_ALLOWED_ACE| unsafe { known.contains(&(*ace).Header.AceType) };
        if security.owner.is_null() || security.group.is_null() || !security.aces().all(is_known) {
            return Err(Error::from(ErrorKind::Unsupported));
        }
        Ok(security)
    }

    /// The entries, which are valid as long as `self`.
    fn aces(&self) -> impl Iterator<Item = *mut ACCESS_ALLOWED_ACE> {
        // SAFETY: a DACL that is not null is valid.
        let count = unsafe { self.dacl.as_ref() }.map_or(0, |dacl| dacl.AceCount);
        (0..count.into()).filter_map(|index| {
            let mut ace = null_mut();
            // SAFETY: as above, and `index` is in range.
            (unsafe { GetAce(self.dacl, index, &raw mut ace) } != 0).then_some(ace.cast())
        })
    }

    fn class(&self, sid: PSID) -> Class {
        // SAFETY: `sid` and those in `self` are valid.
        let (is_owner, is_group) = unsafe {
            (
                EqualSid(sid, self.owner) != 0,
                EqualSid(sid, self.group) != 0,
            )
        };
        // SAFETY: as above.
        let is = |kind| unsafe { IsWellKnownSid(sid, kind) != 0 };
        if is_owner || is(WinCreatorOwnerRightsSid) {
            Class::Owner
        } else if is(WinLocalSystemSid) || is(WinBuiltinAdministratorsSid) {
            Class::System
        } else if is(WinWorldSid) || is(WinAuthenticatedUserSid) || is(WinBuiltinUsersSid) {
            Class::Other
        } else if is_group {
            Class::Group
        } else {
            Class::Named
        }
    }

    /// The rights that the entries for `classes` add up to. As in an access
    /// check, the first entry to mention a right decides about it.
    fn granted(&self, classes: &[Class]) -> u32 {
        let (mut allowed, mut denied) = (0, 0);
        for ace in self.aces() {
            let class = self.class(account(ace));
            // SAFETY: `read` let only entries of this layout through.
            let ACCESS_ALLOWED_ACE { Header, Mask, .. } = unsafe { *ace };
            if Header.AceFlags & INHERIT_ONLY != 0 || !classes.contains(&class) {
                continue;
            }
            if matches!(Header.AceType, ALLOWED | ALLOWED_CALLBACK) {
                allowed |= Mask & !denied;
            } else if class != Class::Named {
                // What one named account is denied, another may still have.
                denied |= Mask & !allowed;
            }
        }
        allowed
    }

    fn mode(&self) -> u32 {
        if self.dacl.is_null() {
            return 0o777;
        }
        let bits = |rights: u32, write: u32| {
            u32::from(rights & FILE_READ_DATA != 0) << 2
                | u32::from(rights & write != 0) << 1
                | u32::from(rights & FILE_EXECUTE != 0)
        };
        // Who can change the permissions can write, except for the owner, who
        // always can.
        let any_write = WRITE | WRITE_DAC | WRITE_OWNER;
        let group = self.granted(&[Class::Group, Class::Other]) | self.granted(&[Class::Named]);
        bits(self.granted(&[Class::Owner, Class::Other]), FILE_WRITE_DATA) << 6
            | bits(group, any_write) << 3
            | bits(self.granted(&[Class::Other]), any_write)
    }

    /// Give `file`, which `self` was read from, the permission bits of `mode`.
    fn write_mode(&self, file: &File, mode: u32, is_dir: bool) -> IOResult<()> {
        let (owner, group, other) = (mode >> 6 & 7, mode >> 3 & 7, mode & 7);
        let everyone = SID {
            Revision: 1,
            SubAuthorityCount: 1,
            IdentifierAuthority: SECURITY_WORLD_SID_AUTHORITY,
            SubAuthority: [0],
        };
        let everyone: PSID = (&raw const everyone).cast_mut().cast();
        // What is created in a directory later on starts with its permissions.
        let flags = if is_dir { INHERIT_TO_ALL } else { 0 };

        // Room for the present entries and five more, aligned as an ACL has to be.
        // SAFETY: the pointers are valid, or null where that is checked.
        let size = unsafe {
            let sids = 2 * GetLengthSid(self.owner) + 2 * GetLengthSid(self.group);
            let present = self.dacl.as_ref().map_or(8, |dacl| dacl.AclSize.into());
            present + 5 * size_of::<ACCESS_ALLOWED_ACE>() as u32 + sids
        };
        let mut acl = vec![0u32; size.div_ceil(4) as usize];
        let acl: *mut ACL = acl.as_mut_ptr().cast();
        // SAFETY: `acl` is writable for `size` bytes.
        check(unsafe { InitializeAcl(acl, size, ACL_REVISION) })?;

        // SAFETY for all three: `acl` was set up above, and the SIDs are valid.
        let allow = |sid, rights| match rights {
            0 => Ok(()),
            _ => check(unsafe { AddAccessAllowedAceEx(acl, ACL_REVISION, flags, rights, sid) }),
        };
        let deny = |sid, bits| match denied_rights(bits) {
            0 => Ok(()),
            rights => check(unsafe { AddAccessDeniedAceEx(acl, ACL_REVISION, flags, rights, sid) }),
        };
        // Keep the entries of accounts that a mode does not speak of, but let
        // the group bits limit what named ones are allowed.
        let keep = |denied: bool| {
            for ace in self.aces() {
                let class = self.class(account(ace));
                let is_named = class == Class::Named;
                let entry = unsafe { &mut *ace };
                if !(is_named || class == Class::System)
                    || denied != matches!(entry.Header.AceType, DENIED | DENIED_CALLBACK)
                {
                    continue;
                }
                entry.Header.AceFlags &= !INHERITED;
                if is_named && !denied {
                    entry.Mask &= allowed_rights(group, is_dir);
                }
                if entry.Mask != 0 {
                    let len = entry.Header.AceSize.into();
                    check(unsafe { AddAce(acl, ACL_REVISION, u32::MAX, ace.cast(), len) })?;
                }
            }
            IOResult::Ok(())
        };

        // Everybody is part of Everyone, and may be part of the group. Where a
        // more specific class is to have less than that, it has to be denied.
        keep(true)?;
        deny(self.owner, !owner & (group | other))?;
        // As on Unix, an owner can always stat, chmod and delete the file.
        let always = FILE_ALL_ACCESS & !(FILE_READ_DATA | WRITE | FILE_EXECUTE | FILE_DELETE_CHILD);
        allow(self.owner, always | allowed_rights(owner, is_dir))?;
        // The group can be the owner, as with a Microsoft account.
        if self.class(self.group) == Class::Group {
            deny(self.group, !group & other)?;
            allow(self.group, allowed_rights(group, is_dir))?;
        }
        keep(false)?;
        allow(everyone, allowed_rights(other, is_dir))?;

        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let descriptor: PSECURITY_DESCRIPTOR = (&raw mut descriptor).cast();
        // Protected, so that no entry of the parent directory gives back what
        // the mode takes away. `SetSecurityInfo` would be shorter, but it also
        // changes everything below a directory.
        //
        // SAFETY: `descriptor` and `acl` are valid and outlive the calls.
        unsafe {
            check(InitializeSecurityDescriptor(descriptor, 1))?;
            check(SetSecurityDescriptorDacl(descriptor, 1, acl, 0))?;
            check(SetSecurityDescriptorControl(
                descriptor,
                SE_DACL_PROTECTED,
                SE_DACL_PROTECTED,
            ))?;
            check(SetKernelObjectSecurity(
                file.as_raw_handle(),
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                descriptor,
            ))
        }
    }
}

/// The sum of the `rights` to read, write and execute that `bits` has set.
fn pick(bits: u32, rights: [u32; 3]) -> u32 {
    let [read, write, execute] = rights;
    ((bits >> 2 & 1) * read) | ((bits >> 1 & 1) * write) | ((bits & 1) * execute)
}

fn allowed_rights(bits: u32, is_dir: bool) -> u32 {
    let rights = [FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE];
    // Removing a file from a directory takes both `w` and `x` on Unix.
    let delete = u32::from(is_dir && bits & 3 == 3) * FILE_DELETE_CHILD;
    pick(bits, rights) | delete
}

/// Only what sets each bit apart: the generic rights have some in common.
fn denied_rights(bits: u32) -> u32 {
    pick(bits, [FILE_READ_DATA, WRITE, FILE_EXECUTE])
}

fn open(path: &Path, access: u32, dereference: bool) -> IOResult<File> {
    let link = u32::from(!dereference) * FILE_FLAG_OPEN_REPARSE_POINT;
    OpenOptions::new()
        .access_mode(access | FILE_READ_ATTRIBUTES)
        // Directories need the first flag.
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | link)
        .open(path)
}

/// Whether `file` has the read-only attribute, which overrides its entries. On
/// a directory, it says something else.
fn is_read_only(file: &File) -> IOResult<bool> {
    let meta = file.metadata()?;
    Ok(!meta.is_dir() && meta.file_attributes() & FILE_ATTRIBUTE_READONLY != 0)
}

/// The permission bits of `path`.
pub fn file_mode(path: &Path, dereference: bool) -> IOResult<u32> {
    let file = open(path, READ_CONTROL, dereference)?;
    let mode = Security::read(&file)?.mode();
    Ok(if is_read_only(&file)? {
        mode & 0o555
    } else {
        mode
    })
}

/// Set the permission bits of `path`.
///
/// # Errors
///
/// Fails with [`ErrorKind::Unsupported`] for what cannot be stored: the setuid,
/// setgid and sticky bits, and most modes on a filesystem without entries.
pub fn set_file_mode(path: &Path, mode: u32, dereference: bool) -> IOResult<()> {
    if mode & !0o777 != 0 {
        return Err(Error::from(ErrorKind::Unsupported));
    }
    let file = open(path, READ_CONTROL | WRITE_DAC, dereference)?;
    let is_dir = file.metadata()?.is_dir();
    let security = Security::read(&file)?;
    // Entries that fit already may be inherited, and can stay so.
    if security.mode() != mode {
        security.write_mode(&file, mode, is_dir)?;
    }
    let read_only = !is_dir && mode & 0o222 == 0;
    if is_read_only(&file)? != read_only {
        let file = open(path, FILE_WRITE_ATTRIBUTES, dereference)?;
        let mut permissions = file.metadata()?.permissions();
        #[allow(clippy::permissions_set_readonly_false, reason = "not a Unix mode")]
        permissions.set_readonly(read_only);
        file.set_permissions(permissions)?;
    }
    // FAT ignores entries. The group has no bits of its own if it is the owner.
    if (file_mode(path, dereference)? ^ mode) & 0o707 != 0 {
        return Err(Error::from(ErrorKind::Unsupported));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_mode_reads_back_as_written() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file");
        File::create(&path).unwrap();
        for mode in 0..=0o777 {
            set_file_mode(&path, mode, true).unwrap();
            let read = file_mode(&path, true).unwrap();
            assert_eq!(read & 0o707, mode & 0o707, "{mode:o} became {read:o}");
        }
        set_file_mode(&path, 0o600, true).unwrap();
    }
}
