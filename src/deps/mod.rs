//! Dependencies: what the project's lockfiles and its agents' configs install,
//! and (in `osv`) which of those have known advisories.

pub mod lockfiles;
pub mod osv;

pub use lockfiles::{Ecosystem, Package, Skipped, agent_packages, discover};
