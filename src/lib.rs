//! A client for the remote-control port of aMule and `amuled`: the EC (External
//! Connections) protocol.
//!
//! With it a program can see what the daemon is downloading, add `ed2k://` links, pause,
//! resume or cancel a download, search the network and download a result, and read or
//! change the folders for incoming and temporary files.
//!
//! ```no_run
//! # fn main() -> Result<(), amule_ec::Error> {
//! let mut amule = amule_ec::Client::connect("127.0.0.1:4712", "my password")?;
//! amule.add_link("ed2k://|file|example.iso|1048576|0123456789ABCDEF0123456789ABCDEF|/")?;
//! for download in amule.downloads()? {
//!     println!("{} {:.0}%", download.name, download.progress() * 100.0);
//! }
//! # Ok(())
//! # }
//! ```
//!
//! In aMule, turn on *Preferences → Remote Controls → Accept external connections* (or
//! `AcceptExternalConnections=1` and `ECPassword` in `amule.conf` for the daemon).
//! The connection is plain TCP: use it on a trusted network or through a tunnel.

mod client;
pub mod codes;
pub mod wire;

pub use client::{
    Server,
    Client, ConnectionState, Directories, Download, DownloadStatus, Error, SearchKind, SearchQuery, SearchResult, Status,
    ed2k_hash_hex,
};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeExamples;
