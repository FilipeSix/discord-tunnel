//! Normal shutdown is handled by ActiveProcess::drop. PDEATHSIG also stops the
//! sidecar if the GUI crashes, without a privileged background service.
use std::{
    io,
    os::unix::process::CommandExt,
    process::{Child, Command},
};

pub struct KillOnCloseJob;

impl KillOnCloseJob {
    pub fn new() -> io::Result<Self> {
        Ok(Self)
    }
    pub fn assign(&self, _child: &Child) -> io::Result<()> {
        Ok(())
    }
}

pub trait PlatformCommandExt {
    fn creation_flags(&mut self, _flags: u32) -> &mut Self;
}

impl PlatformCommandExt for Command {
    fn creation_flags(&mut self, _flags: u32) -> &mut Self {
        let parent = std::process::id() as libc::pid_t;
        // Only async-signal-safe system calls run between fork and exec.
        unsafe {
            self.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    libc::_exit(1);
                }
                // Bound diagnostic output even if a remote endpoint induces a
                // repetitive error. A supervisor still cleans up a TUN child.
                let limit = libc::rlimit {
                    rlim_cur: 8 * 1024 * 1024,
                    rlim_max: 8 * 1024 * 1024,
                };
                if libc::setrlimit(libc::RLIMIT_FSIZE, &limit) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            })
        }
    }
}
