//! The USB serial port, as a byte stream.

use std::io::{self, BufRead, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use usb_bao1x::UsbHid;

/// How long to keep offering data the USB stack will not take, for instance
/// while no host is attached, before giving up on the write.
const SEND_PATIENCE: Duration = Duration::from_secs(2);

/// The port reads through its own buffer, in place of a `BufReader`: what
/// arrives can be a PIN, and the buffer is zeroed once it has been read.
#[derive(Clone)]
pub struct Port {
    usb: Arc<UsbHid>,
    /// What the USB service gave last.
    pending: Vec<u8>,
    /// How much of `pending` has been read.
    read: usize,
}

impl Port {
    pub fn open() -> Self {
        let usb = UsbHid::new();
        // Xous can mirror its log to this port and treat what arrives as
        // console input. Both must be off: the port carries the protocol and
        // nothing else. The log stays on the board's UART pins.
        usb.serial_clear_input_hooks();
        Self {
            usb: Arc::new(usb),
            pending: Vec::new(),
            read: 0,
        }
    }
}

impl BufRead for Port {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        // The USB service answers when data arrives. It can answer with
        // nothing, which here means "ask again", not the end of the stream.
        while self.read == self.pending.len() {
            zeroize::Zeroize::zeroize(&mut self.pending);
            self.read = 0;
            #[cfg(not(feature = "self-test"))]
            crate::PROGRESS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.pending = self.usb.serial_wait_binary();
            #[cfg(not(feature = "self-test"))]
            crate::PROGRESS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            crate::trace!("received {}", self.pending.len());
        }
        Ok(&self.pending[self.read..])
    }

    fn consume(&mut self, amount: usize) {
        self.read = (self.read + amount).min(self.pending.len());
        if self.read == self.pending.len() {
            zeroize::Zeroize::zeroize(&mut self.pending);
            self.read = 0;
        }
    }
}

impl Read for Port {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let available = self.fill_buf()?;
        let count = buf.len().min(available.len());
        buf[..count].copy_from_slice(&available[..count]);
        self.consume(count);
        Ok(count)
    }
}

impl Write for Port {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut waited = Duration::ZERO;
        loop {
            let result = self.usb.serial_send(buf);
            crate::trace!("send {} -> {:?}", buf.len(), result);
            match result {
                Ok(0) if !buf.is_empty() => {
                    // Not configured, or its buffer is full.
                    if waited >= SEND_PATIENCE {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    let pause = Duration::from_millis(2);
                    std::thread::sleep(pause);
                    waited += pause;
                }
                Ok(sent) => return Ok(sent),
                Err(_) => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.usb
            .serial_flush()
            .map_err(|_| io::ErrorKind::BrokenPipe.into())
    }
}
