//! Cross-platform network path monitoring backed by [`zenpath`].
//!
//! Tracks monotonic network generations, reachability ([`PathStatus::Satisfied`]
//! vs [`PathStatus::Unsatisfied`]), and path flags (`expensive`, `constrained`),
//! observing OS network transitions on Apple (`Network.framework`
//! `nw_path_monitor`) and Android (`ConnectivityManager`) with a manual trigger
//! on every platform.

pub use zenpath::{
    MptcpPolicy, MultipathService, PathMonitor, PathSnapshot, PathStatus, PathWatcher,
};
