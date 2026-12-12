//! Answering requests on a byte stream.

use std::io::{self, BufRead, Write};

use baohsm_proto::frame::Direction;
use baohsm_proto::stdio::{read_message, write_message};

use crate::{Hsm, KeyStore, Platform};

/// Answers requests on a serial port until the port fails or ends.
///
/// A serial port can carry leftovers and noise, and the device has nobody to
/// report a bad frame to, so a frame that does not parse is dropped and the
/// next one is read. The port does not say when the host closes it; the host
/// sends `Reset` for that.
///
/// A reply that cannot be written is dropped for the same reason. The host
/// may have gone away before reading it, and the device has to be there for
/// the next one.
pub fn serial<P, K, R, W>(reader: &mut R, writer: &mut W, hsm: &mut Hsm<P, K>) -> io::Result<()>
where
    P: Platform,
    K: KeyStore,
    R: BufRead,
    W: Write,
{
    loop {
        let mut message = match read_message(reader) {
            Ok(Some(message)) if message.direction == Direction::Request => message,
            Ok(Some(_)) => continue,
            Ok(None) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::InvalidData => continue,
            Err(err) => return Err(err),
        };
        let reply = hsm.handle_bytes(&message.body);
        // The request may carry a PIN or a passphrase.
        zeroize::Zeroize::zeroize(&mut message.body);
        // The host gives up on a request that gets no reply.
        let _ = write_message(writer, Direction::Response, message.request_id, &reply);
    }
}
