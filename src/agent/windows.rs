//! Local, per-user named pipes for the credential and Windows OpenSSH agents.

use std::{
    ffi::{c_void, CStr, CString},
    io, mem,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr,
};

use std::mem::{size_of, size_of_val};

use ssh_agent_lib::{
    agent::{Agent, ListeningSocket, Session},
    async_trait,
};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{
            ConvertSidToStringSidA, ConvertStringSecurityDescriptorToSecurityDescriptorA,
            GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
        },
        GetTokenInformation, TokenUser, OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES,
        SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

// Caller supplies a valid SID for the duration of this call.
unsafe fn sid_string(sid: PSID) -> io::Result<String> {
    let mut ascii = ptr::null_mut();
    if unsafe { ConvertSidToStringSidA(sid, &mut ascii) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _allocation = LocalAllocation(ascii.cast());
    Ok(unsafe { CStr::from_ptr(ascii.cast()) }
        .to_string_lossy()
        .into_owned())
}

fn current_sid() -> io::Result<String> {
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle::from_raw_handle(token);
        // TOKEN_USER followed by the inline SID. Align the buffer for TOKEN_USER.
        const WORDS: usize =
            (size_of::<TOKEN_USER>() + SECURITY_MAX_SID_SIZE as usize).div_ceil(size_of::<usize>());
        let mut buffer = [0usize; WORDS];
        let mut size = 0;
        if GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut size,
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
        sid_string((*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

pub fn default_socket_path() -> anyhow::Result<PathBuf> {
    Ok(PathBuf::from(format!(
        r"\\.\pipe\tumpa-{}-cache",
        current_sid()?
    )))
}

pub fn default_ssh_socket_path() -> anyhow::Result<String> {
    Ok(format!(r"\\.\pipe\tumpa-{}-ssh", current_sid()?))
}

/// Check the connected handle before writing any credential. A different
/// account can reserve a predictable pipe name while the agent is stopped.
pub(super) fn verify_owner(pipe: &impl AsRawHandle) -> io::Result<()> {
    unsafe {
        let mut owner = ptr::null_mut();
        let mut descriptor = ptr::null_mut();
        let code = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        );
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        let _allocation = LocalAllocation(descriptor);
        if !owner.is_null() && sid_string(owner)? == current_sid()? {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "credential pipe belongs to another account",
            ))
        }
    }
}

#[derive(Debug)]
pub(crate) struct PipeListener {
    path: PathBuf,
    sddl: CString,
    server: NamedPipeServer,
}

impl PipeListener {
    pub(crate) fn bind(path: &Path) -> io::Result<Self> {
        if !path.to_str().is_some_and(|p| {
            p.strip_prefix(r"\\.\pipe\")
                .is_some_and(|name| !name.is_empty() && !name.contains(['\\', '/']))
        }) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                r"expected a local \\.\pipe\NAME",
            ));
        }
        let sid = current_sid()?;
        // Explicit owner (including elevated sessions) and protected, user-only DACL.
        let sddl = CString::new(format!("O:{sid}D:P(A;;GA;;;{sid})")).unwrap();
        let server = Self::instance(path, &sddl, true)?;
        Ok(Self {
            path: path.into(),
            sddl,
            server,
        })
    }

    fn instance(path: &Path, sddl: &CStr, first: bool) -> io::Result<NamedPipeServer> {
        unsafe {
            let mut sd = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorA(
                sddl.as_ptr().cast(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
            let _allocation = LocalAllocation(sd);
            let mut attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            };
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    path,
                    (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
                )
        }
    }
}

#[async_trait]
impl ListeningSocket for PipeListener {
    type Stream = NamedPipeServer;
    async fn accept(&mut self) -> io::Result<Self::Stream> {
        self.server.connect().await?;
        let next = Self::instance(&self.path, &self.sddl, false)?;
        Ok(mem::replace(&mut self.server, next))
    }
}

impl Agent<PipeListener> for crate::ssh::agent::TumpaBackend {
    fn new_session(&mut self, _: &NamedPipeServer) -> impl Session {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::{Arc, Mutex},
        time::Duration,
    };

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn private_cache_pipe_accepts_successive_clients() {
        let path = PathBuf::from(format!(r"\\.\pipe\tumpa-cache-test-{}", std::process::id()));
        let mut listener = PipeListener::bind(&path).unwrap();
        assert!(
            PipeListener::bind(&path).is_err(),
            "a second agent acquired the same name"
        );
        let server = tokio::spawn(async move {
            let cache = Arc::new(Mutex::new(crate::cache::CredentialCache::new()));
            let deduper = Arc::new(super::super::pinentry::PromptDeduper::new());
            loop {
                let pipe = listener.accept().await.unwrap();
                tokio::spawn(super::super::handle_client(
                    pipe,
                    cache.clone(),
                    deduper.clone(),
                    60,
                ));
            }
        });
        let send = |line| super::super::request(&path, line, Duration::from_secs(2)).unwrap();
        assert_eq!(
            send("PUT_PASSPHRASE pin:AAAAAAAAAAAAAAAA dGVzdA==\n").trim(),
            "OK"
        );
        assert_eq!(
            send("GET_PASSPHRASE pin:AAAAAAAAAAAAAAAA\n").trim(),
            "PASSPHRASE dGVzdA=="
        );
        assert_eq!(send("CLEAR_ALL\n").trim(), "OK");
        assert_eq!(
            send("GET_PASSPHRASE pin:AAAAAAAAAAAAAAAA\n").trim(),
            "NOT_FOUND"
        );
        server.abort();
    }
}
