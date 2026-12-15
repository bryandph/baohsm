//! Wire protocol shared by the baohsm device and host.
//!
//! A message is a [`message::Request`] or [`message::Response`] serialised
//! with postcard. A message travels as one or more [`frame::Frame`]s, each
//! COBS-encoded and terminated by a zero byte so that a byte stream can be
//! resynchronised.

#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod cobs;
pub mod frame;
pub mod message;
#[cfg(feature = "std")]
pub mod stdio;
