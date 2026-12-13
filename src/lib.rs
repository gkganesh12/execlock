//! execlock: pin and guard the files AI coding agents and IDEs execute automatically.
//!
//! The pipeline is: [`registry`] decides which paths are auto-exec surfaces, [`parsers`]
//! reduce each file to canonical [`model::ExecEntry`]s (hashing only executable fields),
//! [`scan`] walks a tree, [`lockfile`] persists the approved set, [`diff`] compares,
//! and [`watch`] re-checks changed files and can revert them from the [`store`].

pub mod diff;
pub mod eventlog;
pub mod hash;
pub mod jsonc;
pub mod lockfile;
pub mod model;
pub mod parsers;
pub mod registry;
pub mod sarif;
pub mod scan;
pub mod store;
pub mod watch;
