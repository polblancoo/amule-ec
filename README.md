# amule-ec

[![crates.io](https://img.shields.io/crates/v/amule-ec.svg)](https://crates.io/crates/amule-ec)
[![docs.rs](https://docs.rs/amule-ec/badge.svg)](https://docs.rs/amule-ec)

A small Rust client for the remote-control port of **aMule** and **amuled**
(the EC, *External Connections*, protocol).

With it a program can:

- log in and read the daemon's state: speeds, limits, ed2k and Kad connection
- list the download queue with progress, speed, sources and ETA
- **add `ed2k://` links**
- **pause, resume, stop and cancel** a download
- **search** the network (server, global or Kad) and download a result
- **read and change the folders** for finished downloads and for temporary parts
- connect and disconnect the daemon from the networks
- **list the eD2k servers** (users, files, ping), connect to one, add or remove one, and refresh the list from a `server.met` URL

Tested against aMule 2.3.3 and 3.0.1. Note: aMule 2.3.3 stops when it downloads a server list over HTTP
(`update_servers_from_url`), 3.x does not.

It is plain blocking Rust over `std::net`, with one dependency (`md5`). It does not
implement the eD2k or Kad networks itself: aMule does the downloading, this crate
tells it what to do.

```rust,no_run
use amule_ec::{Client, SearchQuery};

fn main() -> Result<(), amule_ec::Error> {
    let mut amule = Client::connect("127.0.0.1:4712", "my password")?;

    amule.add_link("ed2k://|file|example.iso|1048576|0123456789ABCDEF0123456789ABCDEF|/")?;

    for d in amule.downloads()? {
        println!("{:>5.1}%  {:?}  {}", d.progress() * 100.0, d.status, d.name);
        if d.paused {
            if let Some(hash) = d.hash {
                amule.resume(&hash)?;
            }
        }
    }

    amule.search(&SearchQuery::new("ubuntu iso"))?;
    // ...poll `search_progress()`, then:
    for found in amule.search_results()?.iter().take(5) {
        println!("{} ({} sources)", found.name, found.sources);
    }

    let mut folders = amule.directories()?;
    folders.incoming = "/data/downloads".into();
    folders.temp = "/data/temp".into();
    amule.set_directories(&folders)
}
```

## Turn on the remote port

- **aMule (GUI):** *Preferences → Remote Controls → Accept external connections*, and set a password.
- **amuled:** in `amule.conf`, section `[ExternalConnect]`:

  ```ini
  AcceptExternalConnections=1
  ECAddress=127.0.0.1
  ECPort=4712
  ECPassword=<md5 of your password, in hex>
  ```

  `ECPassword` holds the MD5 of the password (`printf '%s' 'my password' | md5sum`).
  If you have that hash and not the password, use `Client::connect_with_hash`.

The connection is plain TCP. Keep it on `127.0.0.1`, a trusted network or a tunnel
(for example `ssh -L 4712:127.0.0.1:4712 server`).

## Tested against a real daemon

The unit tests need nothing. The integration tests in `tests/daemon.rs` run against a real
`amuled` (2.3.3) and are ignored by default:

```sh
AMULE_EC_ADDR=127.0.0.1:4712 AMULE_EC_PASSWORD=test cargo test -- --ignored --test-threads=1
```

They add a link, pause, resume and cancel it, change the folders and put them back, and
check that a wrong password is refused. Reading search *results* is covered by a unit test
on the tag format only; a daemon with no network connection has none to return.

## What it does not do (yet)

- Compression (zlib) and the compact number encoding: this client never asks for them, so the
  daemon never uses them.
- The upload queue, shared files, servers list, categories and the log.
- Async. Wrap calls in `spawn_blocking` if you need it.

The protocol comes from aMule's own source (`src/libs/ec`).

## License

MIT or Apache-2.0, at your option.
