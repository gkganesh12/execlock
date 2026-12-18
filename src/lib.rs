//! execlock: pin and guard the files AI coding agents and IDEs execute automatically.
//!
//! The pipeline is: [`registry`] decides which paths are auto-exec surfaces, [`parsers`]
//! reduce each file to canonical [`model::ExecEntry`]s (hashing only executable fields),
//! [`scan`] walks a tree, [`lockfile`] persists the approved set, [`diff`] compares,
//! and [`watch`] re-checks changed files and can revert them from the [`store`].
//! [`mcp`] serves the read-only checks to AI agents over the Model Context Protocol.

pub mod attribution;
pub mod baseline;
pub mod checks;
pub mod ci_init;
pub mod deps;
pub mod diff;
pub mod eventlog;
pub mod fix;
pub mod fsutil;
pub mod guard;
pub mod hash;
pub mod jsonc;
pub mod lockfile;
pub mod mcp;
pub mod mcp_pin;
pub mod model;
pub mod net;
pub mod notify;
pub mod parsers;
pub mod protect;
pub mod registry;
pub mod review;
pub mod sarif;
pub mod sbom;
pub mod scan;
pub mod score;
pub mod secrets;
pub mod signatures;
pub mod signing;
pub mod store;
pub mod unpinned;
pub mod watch;
