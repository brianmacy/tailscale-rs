//! Which DERP region is our home. As in Go (`addReportHistoryAndSetPreferredDERP`).

use core::time::Duration;

use tokio::time::Instant;
use ts_control::{DerpMap, DerpRegion};
use ts_derp::RegionId;

use crate::Latencies;

/// How long measurements count. All regions are asked every 5 minutes, so that there is always one
/// of each.
const MAX_AGE: Duration = Duration::from_secs(5 * 60 + 5);

/// A new region must be faster by this much. Otherwise two similar ones would alternate.
const MIN_DIFFERENCE: Duration = Duration::from_millis(10);

/// If a region's server has sent something this recently, the region works, though it did not answer
/// the last measurement.
const HEARD_RECENTLY: Duration = Duration::from_secs(8);

/// The same if there is no measurement at all: two keep-alives of the server.
const HEARD_KEEP_ALIVE: Duration = Duration::from_secs(2 * 60);

/// Whether a region can be our home. Some have servers for STUN only.
pub fn can_be_home(region: &DerpRegion) -> bool {
    !region.info.no_measure_no_home && region.servers.iter().any(|server| !server.stun_only)
}

/// Chooses the home region from the measurements of the last minutes.
///
/// Each change has to reach all peers through control, so it has to be worth it.
#[derive(Debug, Default)]
pub struct HomePicker {
    history: Vec<(Instant, Latencies)>,
    home: Option<RegionId>,
}

impl HomePicker {
    /// The region that was chosen last.
    pub fn home(&self) -> Option<RegionId> {
        self.home
    }

    /// Forgets how far the regions were, as after a change of the network. The home region stays until the
    /// next measurement.
    pub fn forget_latencies(&mut self) {
        self.history.clear();
    }

    /// Adds a measurement and returns the region that is best now, if any is known to work.
    /// `last_heard` is when the server of the region that was chosen last has sent something.
    pub fn update(
        &mut self,
        map: &DerpMap,
        latency: Latencies,
        last_heard: Option<Instant>,
    ) -> Option<RegionId> {
        let now = Instant::now();
        let old = self.home.filter(|home| map.contains_key(home));
        let old_latency = old.and_then(|old| latency.get(&old).copied());
        let heard_within = |limit| last_heard.is_some_and(|at| at + limit > now);

        self.history.push((now, latency));
        self.history.retain(|&(at, _)| now - at <= MAX_AGE);
        let recent = |region: RegionId| {
            let measured = self.history.iter().filter_map(|(_, all)| all.get(&region));
            measured.min().copied()
        };

        // Only those that work now, but by their best time.
        let (_, latency) = self.history.last()?;
        let usable = latency
            .keys()
            .filter(|region| map.get(region).is_some_and(can_be_home));
        let fastest = usable
            .filter_map(|&region| Some((recent(region)?, region)))
            .min();

        self.home = match (fastest, old) {
            (None, _) => old.filter(|_| heard_within(HEARD_KEEP_ALIVE)),
            (Some((fastest, region)), Some(old)) if region != old => {
                let keep = match old_latency {
                    Some(latency) => {
                        latency.saturating_sub(fastest) < MIN_DIFFERENCE
                            || fastest > latency / 3 * 2
                    }
                    None => heard_within(HEARD_RECENTLY),
                };
                Some(if keep { old } else { region })
            }
            (Some((_, region)), _) => Some(region),
        };
        self.home
    }
}

#[cfg(test)]
mod tests {
    use tokio::time::sleep;
    use ts_derp::{IpUsage, RegionInfo, ServerConnInfo, TlsValidationConfig};

    use super::*;

    fn id(id: u32) -> RegionId {
        RegionId(id.try_into().unwrap())
    }

    fn map(regions: &[u32]) -> DerpMap {
        let region = |&number: &u32| {
            let server = ServerConnInfo {
                hostname: String::new(),
                ipv4: IpUsage::Disable,
                ipv6: IpUsage::Disable,
                tls_validation_config: TlsValidationConfig::CommonName {
                    common_name: String::new(),
                },
                https_port: 443,
                stun_port: None,
                stun_only: false,
                supports_port_80: false,
            };
            let info = RegionInfo {
                name: String::new(),
                code: String::new(),
                no_measure_no_home: false,
            };
            let servers = vec![server];
            (id(number), DerpRegion { info, servers })
        };
        regions.iter().map(region).collect()
    }

    /// Seconds from the last measurement to this one, and the latencies in milliseconds.
    type Step<'a> = (u64, &'a [(u32, u64)]);

    /// The region after some measurements. `heard` is when, in milliseconds from the start, the first
    /// region has last sent something, and `last_map` the regions that there are in the last step.
    async fn home(steps: &[Step<'_>], heard: Option<u64>, last_map: &[u32]) -> Option<u32> {
        let start = Instant::now();
        let heard = heard.map(|ms| start + Duration::from_millis(ms));
        let mut picker = HomePicker::default();
        for (n, &(after, latencies)) in steps.iter().enumerate() {
            sleep(Duration::from_secs(after)).await;
            let latencies = latencies.iter();
            let latencies = latencies.map(|&(n, ms)| (id(n), Duration::from_millis(ms)));
            let is_last = n + 1 == steps.len();
            let map = map(if is_last { last_map } else { &[1, 2, 3] });
            picker.update(&map, latencies.collect(), heard);
        }
        picker.home().map(|home| home.0.get())
    }

    /// Go's `TestAddReportHistoryAndSetPreferredDERP`, without scores and forced regions.
    #[tokio::test(start_paused = true)]
    async fn gos_cases() {
        const ALL: &[u32] = &[1, 2, 3];
        const BOTH: &[(u32, u64)] = &[(1, 2000), (2, 3000)];
        const ONE_SLOWER: &[(u32, u64)] = &[(1, 4000), (2, 3000)];
        const ONE_GONE: &[(u32, u64)] = &[(2, 3000)];
        const NONE: &[(u32, u64)] = &[];
        /// Name, steps, `heard`, `last_map` and the expected region.
        type Case<'a> = (&'a str, &'a [Step<'a>], Option<u64>, &'a [u32], Option<u32>);

        let cases: [Case<'_>; 15] = [
            ("first_reading", &[(0, BOTH)], None, ALL, Some(1)),
            (
                "with_two",
                &[(0, BOTH), (1, ONE_SLOWER)],
                None,
                ALL,
                Some(1),
            ),
            (
                "but_now_d1_gone",
                &[(0, BOTH), (1, ONE_SLOWER), (2, ONE_GONE)],
                None,
                ALL,
                Some(2),
            ),
            (
                "d1_is_back",
                &[(0, BOTH), (1, ONE_SLOWER), (2, ONE_GONE), (3, ONE_SLOWER)],
                None,
                ALL,
                Some(1),
            ),
            (
                "things_clean_up",
                &[(0, BOTH), (1, BOTH), (600, &[(3, 3000)])],
                None,
                ALL,
                Some(3),
            ),
            (
                "preferred_derp_hysteresis_no_switch",
                &[(0, &[(1, 4000), (2, 5000)]), (1, ONE_SLOWER)],
                None,
                ALL,
                Some(1),
            ),
            (
                "preferred_derp_hysteresis_no_switch_absolute",
                &[(0, &[(1, 4), (2, 5)]), (1, &[(1, 4), (2, 1)])],
                None,
                ALL,
                Some(1),
            ),
            (
                "preferred_derp_hysteresis_do_switch",
                &[(0, &[(1, 4000), (2, 5000)]), (1, &[(1, 4000), (2, 1000)])],
                None,
                ALL,
                Some(2),
            ),
            (
                "preferred_derp_hysteresis_no_switch_pct",
                &[(0, &[(1, 34), (2, 35)]), (1, &[(1, 34), (2, 23)])],
                None,
                ALL,
                Some(1),
            ),
            (
                "saw_derp_traffic",
                &[(0, BOTH), (2, ONE_SLOWER), (2, ONE_GONE)],
                Some(3000),
                ALL,
                Some(1),
            ),
            (
                "saw_derp_traffic_history",
                &[(0, BOTH), (5, ONE_SLOWER), (5, ONE_GONE)],
                Some(2000),
                ALL,
                Some(2),
            ),
            (
                "no_data_keep_home",
                &[(0, BOTH), (30, NONE), (2, NONE), (2, NONE)],
                Some(0),
                ALL,
                Some(1),
            ),
            (
                "no_data_home_expires",
                &[(0, BOTH), (30, NONE), (120, NONE)],
                Some(0),
                ALL,
                None,
            ),
            (
                "removed_home_with_traffic",
                &[(0, BOTH), (2, ONE_GONE)],
                Some(2000),
                &[2, 3],
                Some(2),
            ),
            (
                "removed_home_no_data",
                &[(0, BOTH), (2, NONE)],
                Some(2000),
                &[2, 3],
                None,
            ),
        ];
        for (name, steps, heard, last_map, want) in cases {
            assert_eq!(home(steps, heard, last_map).await, want, "{name}");
        }
    }

    /// What a real node measured: the first region once had a slow moment.
    #[tokio::test(start_paused = true)]
    async fn similar_regions_do_not_alternate() {
        let first: Step<'_> = (0, &[(1, 43), (2, 50)]);
        let home = async |step| home(&[first, step], None, &[1, 2]).await;
        assert_eq!(home((25, &[(1, 43), (2, 29)])).await, Some(1));
        assert_eq!(home((25, &[(1, 43), (2, 20)])).await, Some(2));
    }

    /// The best of the last minutes was measured on another network.
    #[tokio::test(start_paused = true)]
    async fn latencies_of_another_network_do_not_count() {
        let map = map(&[1, 2]);
        let ms = Duration::from_millis;
        let there = [(id(1), ms(5)), (id(2), ms(100))];
        let here = [(id(1), ms(100)), (id(2), ms(20))];
        let mut picker = HomePicker::default();
        assert_eq!(picker.update(&map, there.into(), None), Some(id(1)));
        assert_eq!(picker.update(&map, here.into(), None), Some(id(1)));
        picker.forget_latencies();
        assert_eq!(picker.update(&map, here.into(), None), Some(id(2)));
    }

    #[tokio::test(start_paused = true)]
    async fn a_region_without_relay_is_not_chosen() {
        let mut map = map(&[1, 2, 3]);
        map.get_mut(&id(1)).unwrap().servers[0].stun_only = true;
        map.get_mut(&id(2)).unwrap().info.no_measure_no_home = true;
        let ms = Duration::from_millis;
        let latencies = [(id(1), ms(1)), (id(2), ms(2)), (id(3), ms(100))];
        let mut picker = HomePicker::default();
        assert_eq!(picker.update(&map, latencies.into(), None), Some(id(3)));
    }
}
