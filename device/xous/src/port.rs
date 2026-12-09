//! The USB serial port, as a byte stream.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::Arc;
use std::time::Duration;

use usb_bao1x::UsbHid;

/// How long to keep offering data the USB stack will not take, for instance
/// while no host is attached, before giving up on the write.
const SEND_PATIENCE: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct Port {
    usb: Arc<UsbHid>,
    /// Bytes received and not yet read.
    pending: VecDeque<u8>,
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
            pending: VecDeque::new(),
        }
    }
}

impl Read for Port {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // The USB service answers when data arrives. It can answer with
        // nothing, which here means "ask again", not the end of the stream.
        while self.pending.is_empty() {
            let received = self.usb.serial_wait_binary();
            crate::trace!(
                "received {} {:x?}",
                received.len(),
                &received[..received.len().min(12)]
            );
            self.pending.extend(received);
        }
        let count = buf.len().min(self.pending.len());
        for (slot, byte) in buf.iter_mut().zip(self.pending.drain(..count)) {
            *slot = byte;
        }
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
