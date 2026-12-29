//! Raemote — private access to the web apps running on your own machine.
//!
//! Raemote pairs a phone with a computer once, finds the web apps already
//! listening on that computer, and proxies them to the phone over an
//! end-to-end encrypted [iroh] connection. There is no account, no public
//! exposure, and no port forwarding.
//!
//! This crate backs two binaries and exposes the modules they share:
//!
//! - `raemoted` — the daemon: persistent identity, pairing, local web-app
//!   discovery, the HTTP proxy, and local IPC.
//! - `raemote` — the CLI: pairs devices, manages the catalog, installs the
//!   background service, and shows logs.
//!
//! # How it fits together
//!
//! [`identity`] loads the persistent iroh key. [`auth`] mints short-lived
//! pairing tokens and remembers authorized devices. [`bind`], [`http`] and
//! [`ssh`] are the three iroh ALPNs: pairing, the HTTP API guarded by
//! [`auth`], and SSH forwarding to a local `sshd` (opt-in). The
//! [`discovery`] engine and [`catalog`] turn the machine's listening sockets
//! into a list of web apps. [`daemon`] wires it all together, and [`ipc`] lets
//! the CLI drive a running daemon over a Unix socket. [`config`] describes the
//! on-disk configuration, and [`proxy`] and [`lock`] add an outbound proxy and
//! a single-instance guard. [`connector`] is the CLI's own local web client
//! (`raemote connect`), pairing this machine and reverse-proxying a remote
//! server's apps to `127.0.0.1`. [`ssh_client`] is the CLI-side `raemote ssh`
//! login that hands a tunneled loopback port to the system `ssh` client, or
//! (`--proxy`) speaks SSH on stdio for use as an OpenSSH `ProxyCommand`.
//! [`ssh_config`] writes managed `Host` entries into `~/.ssh/config` so git,
//! scp and rsync can use those aliases directly. [`watchdog`] keeps the endpoint reachable by
//! rebuilding it in place when iroh's relay task stalls.
//!
//! # Configuration
//!
//! Configuration is read from `~/.raemote/config.toml` and may be overridden by
//! `RAEMOTE_*` environment variables. See [`config`] for the schema.
//!
//! # Getting started
//!
//! The [README](https://github.com/raemote/raemote_cli#readme) covers
//! installation, pairing, and everyday use.
//!
//! [iroh]: https://iroh.computer

#![warn(missing_docs)]

pub mod alerts;
pub mod auth;
pub mod bind;
pub mod catalog;
pub mod config;
pub mod connector;
pub mod daemon;
pub mod discovery;
pub mod http;
pub mod identity;
pub mod ipc;
pub mod iroh_stream;
pub mod lock;
pub mod logs;
pub mod mdns;
pub mod origin;
pub mod proxy;
pub mod push;
pub mod qr;
pub mod service;
pub mod ssh;
pub mod ssh_client;
pub mod ssh_config;
pub mod tls;
pub mod update;
pub mod watchdog;
pub mod webhook;
