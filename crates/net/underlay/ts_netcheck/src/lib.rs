#![doc = include_str!("../README.md")]

mod derp_latency;
mod home;
pub mod https;
mod report;
pub mod stun;

pub use derp_latency::{Config, RegionResult, latency_map_key, measure_derp_map};
pub use home::{HomePicker, can_be_home};
#[doc(inline)]
pub use https::measure_https_latency;
pub use report::{IpVersions, Latencies, Report, Response, report};
