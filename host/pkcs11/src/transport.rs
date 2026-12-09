//! Reaching the device.
//!
//! Only the emulator's Unix socket is supported so far. The USB serial
//! transport will sit behind the same function.

use std::io::{self, BufReader};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use baohsm_proto::frame::Direction;
use baohsm_proto::message::{self, Request, Response};
use baohsm_proto::stdio::{read_message, write_message};

static NEXT_REQUEST_ID: AtomicU16 = AtomicU16::new(1);

/// How long to wait for the device before giving up.
const TIMEOUT: Duration = Duration::from_secs(10);

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

/// Sends one request and waits for its response.
pub fn call(socket: &Path, request: &Request) -> io::Result<Response> {
    let stream = UnixStream::connect(socket)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.set_write_timeout(Some(TIMEOUT))?;

    let id = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let body = message::encode(request).map_err(|_| invalid("request could not be encoded"))?;
    write_message(&mut &stream, Direction::Request, id, &body)?;

    let reply = read_message(&mut BufReader::new(&stream))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "device closed the link"))?;
    if reply.direction != Direction::Response || reply.request_id != id {
        return Err(invalid("reply does not match the request"));
    }
    message::decode(&reply.body).map_err(|_| invalid("reply could not be decoded"))
}
