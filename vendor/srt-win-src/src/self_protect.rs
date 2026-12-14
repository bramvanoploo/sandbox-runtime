//! Broker / runner self-protection: rewrite this process's own DACL
//! so the sandbox child cannot `OpenProcess(our_pid,
//! PROCESS_VM_*|CREATE_THREAD|CREATE_PROCESS)`.
//!
//! The DACL is replaced with an explicit ALLOW list scoped to SIDs
//! the sandbox child does NOT have enabled in its token:
//!
//!   - SYSTEM (S-1-5-18) — child doesn't carry it
//!   - BUILTIN\Admins — child has it deny-only (LUA token)
//!   - OWNER RIGHTS = `READ_CONTROL` — suppresses the owner's
//!     implicit `WRITE_DAC`, which would otherwise let the child
//!     (same user as the runner = owner) `WRITE_DAC` it
//!
//! `PROTECTED_DACL_SECURITY_INFORMATION` is required: without it
//! the inherited "user has full access to their own process" ACE
//! survives and the rewrite is a no-op for same-user children.
//!
//! Called by both the **broker** (real user, before
//! `CreateProcessWithLogonW`) and the **runner** (`srt-sandbox`,
//! before [`crate::launch::run_lockdown`]) — with DIFFERENT
//! `extra_allow`:
//!
//!   - **broker** passes `Some(real-user-SID)`: the broker runs as
//!     the real user; adding `<real-user>:FA` lets non-elevated
//!     sibling tools (debuggers, task managers) open/query it. The
//!     child runs as `srt-sandbox`, so this ACE does not match the
//!     child.
//!   - **runner** passes `None`: the runner runs as `srt-sandbox`
//!     and so does the locked-down child. An `srt-sandbox:FA` ACE
//!     here would let the child `OpenProcess(PROCESS_CREATE_PROCESS,
//!     runner)` and parent-spawn under the runner's unrestricted
//!     token — exactly what self-protection exists to close. The
//!     runner DACL is therefore `[SY, BA, OW:RC]` only.
//!
//! The runner reaches itself via the `GetCurrentProcess()`
//! pseudo-handle (which bypasses the DACL).

use anyhow::{Context, Result, anyhow};
use std::ffi::c_void;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT, SetSecurityInfo,
};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
use windows::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread};
use windows::core::PWSTR;

use crate::acl::{Allow, Mask, NO_INHERIT, SID_BUILTIN_ADMINS, SID_SYSTEM, build_allow_dacl};

/// Open `current_exe()` with `share_mode = FILE_SHARE_READ` only (no
/// `FILE_SHARE_WRITE|FILE_SHARE_DELETE`) and return the handle. While
/// held, any attempt to open the file for write/delete — and
/// therefore rename-over / `MoveFileEx` /
/// `SetFileInformationByHandle(FileRenameInfo)` onto it — fails with
/// `ERROR_SHARING_VIOLATION`. Closes the "sandboxed command
/// overwrites the broker → next exec runs attacker binary" hole for
/// standalone `srt-win.exe` consumers under a `.`-granted cwd. Moot
/// when the consumer sets `srtWin.path = process.execPath` (a running
/// binary is already section-mapped), but standalone
/// `vendor/srt-win.exe` needs it.
///
/// Defense-in-depth only — call sites treat failure as
/// warn-and-continue so a third-party opener holding DELETE access
/// (AV/indexer/updater) can't DoS the exec path.
pub fn share_lock_current_exe() -> Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows::Win32::Storage::FileSystem::FILE_SHARE_READ;
    std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(std::env::current_exe().context("current_exe")?)
        .context("open current_exe with FILE_SHARE_READ-only")
}

/// Rewrite the current process's AND current thread's DACLs to
/// SYSTEM + Admins + `OWNER_RIGHTS:READ_CONTROL`, plus an optional
/// `extra_allow:GENERIC_ALL` ACE. Using `GENERIC_ALL` lets the same
/// aligned ACL map cleanly to `PROCESS_ALL_ACCESS` on the process
/// object and `THREAD_ALL_ACCESS` on the thread object. The broker
/// passes its real-user SID so non-elevated real-user tools can still
/// query/debug it; the runner passes `None` (see module doc).
/// Idempotent — safe to call once per `srt-win exec` / `runner`
/// invocation.
pub fn install_broker_dacl(extra_allow: Option<&str>) -> Result<()> {
    let mut aces = Vec::with_capacity(4);
    aces.push(Allow(SID_SYSTEM, Mask::GENERIC_ALL, NO_INHERIT));
    if let Some(e) = extra_allow {
        aces.push(Allow(e, Mask::GENERIC_ALL, NO_INHERIT));
    }
    aces.push(Allow(SID_BUILTIN_ADMINS, Mask::GENERIC_ALL, NO_INHERIT));
    aces.push(Allow::OWNER_RIGHTS);

    let acl = build_allow_dacl(&aces).context("build self-protect DACL")?;
    unsafe {
        // PROTECTED strips inherited ACEs — without it the user
        // SID's default "full access to own process/thread" inherited
        // grant fires and the rewrite is a no-op.
        for (handle, label) in [
            (GetCurrentProcess(), "process"),
            (GetCurrentThread(), "thread"),
        ] {
            let r = SetSecurityInfo(
                handle,
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                None,
                None,
                Some(acl.as_ptr()),
                None,
            );
            if r.is_err() {
                return Err(anyhow!("SetSecurityInfo(broker {label} DACL): {r:?}"));
            }
        }
    }
    // `acl` can drop here — `SetSecurityInfo` copies the ACL into
    // the kernel objects' SECURITY_DESCRIPTORs.

    // Diagnostic: read back and dump the DACL as SDDL so CI can
    // confirm exactly what's on the broker process. Gated on
    // SANDBOX_RUNTIME_WIN_DEBUG — production callers (one exec per
    // user command) don't want a stderr line per command.
    if std::env::var_os("SANDBOX_RUNTIME_WIN_DEBUG").is_some() {
        match read_self_dacl_sddl() {
            Some(sddl) => eprintln!("srt-win: self-protect applied (DACL: {sddl})"),
            None => eprintln!("srt-win: self-protect applied"),
        }
    }
    Ok(())
}

/// Best-effort read of the current process's DACL as an SDDL
/// string. Returns `None` on any failure rather than erroring —
/// this is diagnostic only.
fn read_self_dacl_sddl() -> Option<String> {
    use crate::util::{from_pwstr, local_free};
    use windows::Win32::Security::PSECURITY_DESCRIPTOR;
    unsafe {
        let mut psd = PSECURITY_DESCRIPTOR::default();
        let r = GetSecurityInfo(
            HANDLE(GetCurrentProcess().0),
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            Some(&mut psd),
        );
        if r.is_err() || psd.0.is_null() {
            return None;
        }
        let mut s = PWSTR::null();
        let ok = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            psd,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &mut s,
            None,
        );
        local_free(psd.0);
        if ok.is_err() {
            return None;
        }
        let out = from_pwstr(s);
        local_free(s.0 as *mut c_void);
        Some(out)
    }
}
