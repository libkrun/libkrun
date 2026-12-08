// SPDX-License-Identifier: Apache-2.0
//
//! Types shared between the host side of libkrun (`libkrun_init`) and the
//! guest init binary (`krun-init`).
//!
//! The contract between the two is private to libkrun: both sides ship
//! together, so the wire format in [`control`] may change at any time.

#[cfg(unix)]
pub mod control;
pub mod init_schema;

#[cfg(all(feature = "client", unix))]
pub mod client;

#[cfg(feature = "ffi")]
#[ffier::reexport]
pub use self::init_schema::Resource;
