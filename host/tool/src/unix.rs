//! Reading a secret from the terminal without echo, on Unix.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::ptr;
use std::sync::atomic::{AtomicI32, Ordering};

use zeroize::Zeroizing;

use crate::secret_line;

/// Asks for a secret on the controlling terminal, with echo off.
pub(crate) fn secret(prompt: &str, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut tty = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
    write!(tty, "{prompt}: ")?;
    tty.flush()?;
    let _echo = EchoOff::new(&tty)?;
    let line = secret_line(&mut &tty, max);
    writeln!(tty)?;
    line
}

/// The terminal whose echo is off, and the settings to put back, for the
/// signal handler. The descriptor is -1 when there is nothing to put back.
static ECHO_FD: AtomicI32 = AtomicI32::new(-1);
static mut ECHO_SAVED: MaybeUninit<libc::termios> = MaybeUninit::uninit();

/// The signals that end the program from the keyboard or from outside.
const ENDING: [libc::c_int; 4] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

/// Puts the terminal's echo back, then lets the signal do what it would
/// have done. Only calls that are safe in a signal handler are made.
extern "C" fn restore_echo(signal: libc::c_int) {
    let fd = ECHO_FD.load(Ordering::SeqCst);
    // SAFETY: the settings were written before the descriptor was, and are
    // not written again while it is set. The signal is raised again with
    // its default action, which ends the program.
    unsafe {
        if fd >= 0 {
            libc::tcsetattr(fd, libc::TCSANOW, ptr::addr_of!(ECHO_SAVED).cast());
        }
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

/// Turns terminal echo off until dropped, or until a signal ends the
/// program: Ctrl-C at the prompt must not leave the terminal silent.
struct EchoOff {
    fd: i32,
    saved: libc::termios,
    /// What each of the ending signals did before.
    handlers: [libc::sighandler_t; ENDING.len()],
}

impl EchoOff {
    fn new(tty: &File) -> io::Result<Self> {
        use std::os::fd::AsRawFd;
        let fd = tty.as_raw_fd();
        let mut saved = unsafe { std::mem::zeroed::<libc::termios>() };
        // SAFETY: `fd` is an open terminal and `saved` is a valid termios.
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: no handler reads the settings until the descriptor is set,
        // which comes after.
        unsafe { ptr::addr_of_mut!(ECHO_SAVED).write(MaybeUninit::new(saved)) };
        ECHO_FD.store(fd, Ordering::SeqCst);
        let handler = restore_echo as extern "C" fn(libc::c_int) as libc::sighandler_t;
        let handlers = ENDING.map(|signal| {
            // SAFETY: the handler is a function of the right type.
            let before = unsafe { libc::signal(signal, handler) };
            // A signal the program was started ignoring stays ignored.
            if before == libc::SIG_IGN {
                // SAFETY: as above.
                unsafe { libc::signal(signal, libc::SIG_IGN) };
            }
            before
        });
        let echo = Self {
            fd,
            saved,
            handlers,
        };
        let mut quiet = saved;
        quiet.c_lflag &= !libc::ECHO;
        // SAFETY: as above. Dropping `echo` on failure undoes the rest.
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(echo)
    }
}

impl Drop for EchoOff {
    fn drop(&mut self) {
        // SAFETY: restores the settings read in `new` on the same terminal,
        // and the signals' earlier handlers.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved);
            ECHO_FD.store(-1, Ordering::SeqCst);
            for (signal, before) in ENDING.into_iter().zip(self.handlers) {
                if before != libc::SIG_ERR {
                    libc::signal(signal, before);
                }
            }
        }
    }
}
