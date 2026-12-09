//! Reaching the device.
//!
//! Only the emulator's Unix socket is supported so far. The USB serial
//! transport will sit behind the same two functions.

use std::io::{self, BufReader};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use baohsm_proto::frame::{Direction, MAX_MESSAGE};
use baohsm_proto::message::{self, Request, Response};
use baohsm_proto::stdio::{read_message, write_message};

/// The link to the device. A login on the device lasts as long as this does.
pub type Link = UnixStream;

static NEXT_REQUEST_ID: AtomicU16 = AtomicU16::new(1);

/// How long to wait for the device before giving up.
const TIMEOUT: Duration = Duration::from_secs(10);

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

pub fn connect(socket: &Path) -> io::Result<Link> {
    let link = UnixStream::connect(socket)?;
    link.set_read_timeout(Some(TIMEOUT))?;
    link.set_write_timeout(Some(TIMEOUT))?;
    Ok(link)
}

/// Encodes a request. `None` means it is larger than one message may be, so
/// it cannot be sent at all.
pub fn encode(request: &Request) -> Option<Vec<u8>> {
    message::encode(request)
        .ok()
        .filter(|body| body.len() <= MAX_MESSAGE)
}

/// Sends one encoded request and waits for its response. After an error the
/// link is in an unknown state and must be dropped.
pub fn call(link: &Link, body: &[u8]) -> io::Result<Response> {
    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    write_message(&mut &*link, Direction::Request, id, body)?;

    let reply = read_message(&mut BufReader::new(link))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "device closed the link"))?;
    if reply.direction != Direction::Response || reply.request_id != id {
        return Err(invalid("reply does not match the request"));
    }
    message::decode(&reply.body).map_err(|_| invalid("reply could not be decoded"))
}
