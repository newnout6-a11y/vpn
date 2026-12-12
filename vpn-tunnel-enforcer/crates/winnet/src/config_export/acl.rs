//! Verify access on the actual pinned handles. Never broaden or repair the
//! surrounding directory's ACL. Unsupported grants make the path ineligible.
use std::ptr;

use vpnte_base::AppResult;
use windows::Win32::Foundation::{GENERIC_ALL, GENERIC_WRITE, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo,
    SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    GetSecurityDescriptorControl, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner,
    INHERIT_ONLY_ACE, IsValidAcl, IsValidSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
};
use windows::Win32::Storage::FileSystem::{
    DELETE, FILE_ADD_FILE, FILE_ADD_SUBDIRECTORY, FILE_ALL_ACCESS, FILE_DELETE_CHILD,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
};
use windows::core::{BOOL, HSTRING, PWSTR};

use super::unsafe_path;

const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

fn trusted(sid: &str, user: &str) -> bool {
    sid == user || matches!(sid, SYSTEM | ADMINISTRATORS | TRUSTED_INSTALLER)
}

/// LocalAlloc owner. Win32 produced the descriptor from SDDL or a kernel
/// file object, never from untrusted serialized configuration bytes.
pub(super) struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: owns the LocalAlloc allocation, released once.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

impl Descriptor {
    pub(super) fn private(user: &str) -> AppResult<Self> {
        let sd = Self::parse(&format!("O:{user}D:P(A;;FA;;;SY)(A;;FA;;;{user})"))?;
        sd.verify_file(user)?;
        Ok(sd)
    }

    fn parse(sddl: &str) -> AppResult<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: valid terminated input and output address; the descriptor
        // receives its allocation only on success.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(|_| unsafe_path())?;
        Ok(Self(sd))
    }

    pub(super) fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        }
    }

    pub(super) fn query(h: HANDLE) -> AppResult<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: a live handle with READ_CONTROL, and a valid output slot.
        unsafe {
            GetSecurityInfo(
                h,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut sd),
            )
        }
        .ok()
        .map_err(|_| unsafe_path())?;
        Ok(Self(sd))
    }

    fn owner(&self) -> AppResult<String> {
        let (mut owner, mut defaulted) = (PSID::default(), BOOL::default());
        // SAFETY: valid descriptor, owner SID remains borrowed from self.
        unsafe {
            GetSecurityDescriptorOwner(self.0, &mut owner, &mut defaulted)
                .map_err(|_| unsafe_path())?;
            sid_text(owner)
        }
    }

    fn dacl(&self) -> AppResult<*mut ACL> {
        let (mut present, mut defaulted) = (BOOL::default(), BOOL::default());
        let mut acl = ptr::null_mut();
        // SAFETY: Win32 keeps the ACL in the descriptor owned by self.
        unsafe {
            GetSecurityDescriptorDacl(self.0, &mut present, &mut acl, &mut defaulted)
                .map_err(|_| unsafe_path())?;
            if !present.as_bool() || acl.is_null() || !IsValidAcl(acl).as_bool() {
                return Err(unsafe_path());
            }
        }
        Ok(acl)
    }

    /// Check every effective grant. Unknown ACE forms are not assumed benign.
    fn check_grants(
        &self,
        file: bool,
        mut accepts: impl FnMut(&str, u32) -> bool,
    ) -> AppResult<()> {
        const ALLOW: u8 = 0; // ACCESS_ALLOWED_ACE_TYPE, winnt.h
        const DENY: u8 = 1; // ACCESS_DENIED_ACE_TYPE
        let acl = self.dacl()?;
        // SAFETY: verified non-null ACL, borrowed for the duration of self.
        let count = unsafe { (*acl).AceCount };
        if file && count != 2 {
            return Err(unsafe_path());
        }
        for i in 0..count {
            let mut raw = ptr::null_mut();
            // SAFETY: index is within this validated ACL. Every ACE has a header.
            let header = unsafe {
                GetAce(acl, u32::from(i), &mut raw).map_err(|_| unsafe_path())?;
                raw.cast::<ACE_HEADER>().read_unaligned()
            };
            if file && header.AceFlags != 0 {
                return Err(unsafe_path());
            }
            if !file
                && (header.AceType == DENY || u32::from(header.AceFlags) & INHERIT_ONLY_ACE.0 != 0)
            {
                continue;
            }
            let sid_offset = std::mem::offset_of!(ACCESS_ALLOWED_ACE, SidStart);
            let size = usize::from(header.AceSize);
            if header.AceType != ALLOW || size < sid_offset + 8 {
                return Err(unsafe_path());
            }
            // SAFETY: a basic allow ACE; check the size of the SID's fixed
            // header and all its 32-bit subauthorities before Win32 reads it.
            let (sid, mask) = unsafe {
                let start = raw.cast::<u8>().add(sid_offset);
                let n = usize::from(*start.add(1));
                if size != sid_offset + 8 + 4 * n {
                    return Err(unsafe_path());
                }
                let mask = (&raw const (*raw.cast::<ACCESS_ALLOWED_ACE>()).Mask).read_unaligned();
                (sid_text(PSID(start.cast()))?, mask)
            };
            if !accepts(&sid, mask) {
                return Err(unsafe_path());
            }
        }
        Ok(())
    }

    pub(super) fn verify_file(&self, user: &str) -> AppResult<()> {
        let (mut control, mut revision) = (0, 0);
        // SAFETY: this descriptor and both output slots live through the call.
        unsafe { GetSecurityDescriptorControl(self.0, &mut control, &mut revision) }
            .map_err(|_| unsafe_path())?;
        if control & SE_DACL_PROTECTED.0 == 0 || self.owner()? != user {
            return Err(unsafe_path());
        }
        let (mut me, mut system) = (false, false);
        self.check_grants(true, |sid, mask| {
            me |= sid == user;
            system |= sid == SYSTEM;
            mask == FILE_ALL_ACCESS.0 && (sid == user || sid == SYSTEM)
        })?;
        if !me || !system {
            return Err(unsafe_path());
        }
        Ok(())
    }

    pub(super) fn verify_directory(&self, user: &str, parent: bool) -> AppResult<()> {
        if !trusted(&self.owner()?, user) {
            return Err(unsafe_path());
        }
        let mut changes = DELETE.0
            | FILE_DELETE_CHILD.0
            | WRITE_DAC.0
            | WRITE_OWNER.0
            | FILE_WRITE_ATTRIBUTES.0
            | FILE_WRITE_EA.0
            | GENERIC_ALL.0
            | GENERIC_WRITE.0;
        // A drive root can permit creation of unrelated sibling directories.
        // The selected folder itself must not be a shared drop location.
        if parent {
            changes |= FILE_ADD_FILE.0 | FILE_ADD_SUBDIRECTORY.0;
        }
        self.check_grants(false, |sid, mask| trusted(sid, user) || mask & changes == 0)
    }
}

/// # Safety
/// The SID pointer, if non-null, must be readable through its full length.
unsafe fn sid_text(sid: PSID) -> AppResult<String> {
    let mut out = PWSTR::null();
    // SAFETY: caller supplies a complete SID, or null (rejected).
    if sid.0.is_null() || !unsafe { IsValidSid(sid) }.as_bool() {
        return Err(unsafe_path());
    }
    // SAFETY: valid SID and out parameter. Copy before releasing the LocalAlloc string.
    unsafe {
        ConvertSidToStringSidW(sid, &mut out).map_err(|_| unsafe_path())?;
        let text = out.to_string();
        LocalFree(Some(HLOCAL(out.0.cast())));
        text.map_err(|_| unsafe_path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const USER: &str = "S-1-5-21-101-202-303-1001";

    #[test]
    fn private_descriptor_has_only_two_protected_grants() {
        let sd = Descriptor::private(USER).expect("private ACL");
        assert!(!sd.attributes().bInheritHandle.as_bool());
        for value in [
            format!("O:{USER}D:(A;;FA;;;SY)(A;;FA;;;{USER})"),
            format!("O:BAD:P(A;;FA;;;SY)(A;;FA;;;{USER})"),
            format!("O:{USER}D:P(A;;FA;;;SY)(A;;FA;;;{USER})(A;;FR;;;BU)"),
            format!("O:{USER}D:P(A;;FA;;;SY)(A;;FR;;;{USER})"),
            format!("O:{USER}D:P(A;;FA;;;{USER})(A;;FA;;;{USER})"),
            format!("O:{USER}D:P(A;;FA;;;SY)(A;IOCI;FA;;;{USER})"),
        ] {
            assert!(
                Descriptor::parse(&value)
                    .expect("SDDL")
                    .verify_file(USER)
                    .is_err()
            );
        }
    }

    #[test]
    fn only_the_selected_folder_must_exclude_sibling_creators() {
        let sd =
            Descriptor::parse("O:BAD:P(A;;FA;;;SY)(A;;FR;;;BU)(A;;0x4;;;AU)(A;OICIIO;FA;;;CO)")
                .expect("ancestor");
        assert!(sd.verify_directory(USER, false).is_ok());
        assert!(sd.verify_directory(USER, true).is_err());
        for value in [
            "O:WDD:P(A;;FA;;;SY)",
            "O:BAD:P(A;;0x40;;;BU)",
            "O:BAD:P(A;;0x100;;;AU)",
            "O:BAD:P(A;;WD;;;AU)",
            "O:BAD:P(A;;GW;;;AU)",
            "O:BAD:P(A;;GA;;;AU)",
        ] {
            assert!(
                Descriptor::parse(value)
                    .expect("SDDL")
                    .verify_directory(USER, false)
                    .is_err()
            );
        }
    }
}
