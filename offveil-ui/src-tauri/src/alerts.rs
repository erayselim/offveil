//! Decides when a system notification is worth showing. Pure logic: the caller
//! supplies the clock and what it observed, see `monitor`.

use crate::core_ipc::Status;
use std::time::{Duration, Instant};

/// Windows restarts a crashed core after five seconds and a start takes a few
/// more, so most crashes are over before this.
const DOWN_AFTER: Duration = Duration::from_secs(20);
/// A reconnection in progress deserves more patience.
const RECONNECTING_AFTER: Duration = Duration::from_secs(30);
/// The core retries most limited states every two minutes: let one retry finish.
const LIMITED_AFTER: Duration = Duration::from_secs(3 * 60);
/// Good news waits until protection holds.
const RECOVERED_AFTER: Duration = Duration::from_secs(10);
/// Protection that keeps failing and recovering is one story, not many.
const ALERT_INTERVAL: Duration = Duration::from_secs(15 * 60);

const CHECK_IDLE: Duration = Duration::from_secs(10);
/// Only while an answer is due within the next moments.
const CHECK_CLOSELY: Duration = Duration::from_secs(2);
const CLOSE_WATCH: Duration = Duration::from_secs(60);
/// A longer silence between observations means the computer slept.
const SLEEP_GAP: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Health {
    Off,
    Connecting,
    Reconnecting,
    Protected,
    /// Protection is on and the core looks for a way to open a blocked group.
    Searching,
    Limited,
    /// The user's own VPN is on, so at most the DNS layer runs. Not a problem.
    Vpn,
    Offline,
    Broken,
}

/// Why protection is not complete; empty when it is.
pub fn reason(status: &Status) -> &str {
    status
        .network
        .as_ref()
        .and_then(|n| n.get("reason"))
        .and_then(|r| r.as_str())
        .unwrap_or_default()
}

fn groups(status: &Status) -> impl Iterator<Item = &serde_json::Value> {
    let groups = status.network.as_ref().and_then(|n| n.get("groups"));
    groups.and_then(|g| g.as_array()).into_iter().flatten()
}

/// Names of the services in use that do not open.
pub fn down_services(status: &Status) -> Vec<&str> {
    groups(status)
        .filter(|g| g["impact"] == "down")
        .filter_map(|g| g["label"].as_str().or(g["id"].as_str()))
        .collect()
}

/// Whether a service is blocked that nobody uses at the moment.
pub fn blocked_unused(status: &Status) -> bool {
    groups(status)
        .any(|g| g["kind"] == "persistent" && g["unreachable"] == true && g["impact"].is_null())
}

impl Health {
    /// Mirrors `connectionState` in src/connection-status.ts. `None` means the
    /// core is not running.
    pub fn of(status: Option<&Status>) -> Self {
        let Some(status) = status else {
            return Self::Off;
        };
        let reason = reason(status);
        let sound = status.protection && status.last_error.is_none() && status.state != "degraded";
        let offline = sound && reason == "offline";
        let limited = sound && !matches!(reason, "" | "offline" | "recovering");
        let gateway_up = status
            .tunnel
            .as_ref()
            .and_then(|t| t.get("up"))
            .and_then(|up| up.as_bool())
            != Some(false);
        match status.transition.as_deref() {
            Some("network_heal") => return Self::Reconnecting,
            Some("path_search") if sound && !offline => return Self::Searching,
            // Changing a path inside a limited session keeps it in service.
            Some("transport_recovery") if !(limited && gateway_up) => return Self::Reconnecting,
            _ => {}
        }
        match status.state.as_str() {
            "starting" => Self::Connecting,
            "stopping" => Self::Off,
            _ if offline => Self::Offline,
            _ if sound && matches!(reason, "vpn_active" | "vpn_dns") => Self::Vpn,
            _ if limited => Self::Limited,
            _ if sound => Self::Protected,
            _ if status.protection => Self::Broken,
            _ => Self::Off,
        }
    }

    pub fn working(self) -> bool {
        matches!(
            self,
            Self::Protected | Self::Searching | Self::Limited | Self::Vpn | Self::Offline
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alert {
    Down,
    Limited,
    ConnectFailed,
    Recovered,
}

#[derive(Debug, Clone, Copy)]
pub struct Observation {
    pub health: Health,
    /// The core's mark that protection is supposed to be on. Stopping, quitting
    /// and updating clear it; a crash does not.
    pub wanted: bool,
    /// The core says it will not try again, so waiting has no point.
    pub gave_up: bool,
    /// The computer has a network route at all.
    pub online: bool,
    /// The panel shows the state already, or notifications are switched off.
    pub quiet: bool,
    /// The user started, stopped or changed something since the last step.
    pub user_acted: bool,
    /// The automatic connection at launch used up all its attempts.
    pub connect_failed: bool,
    /// A blocked service fell out of use, so the end of a limited spell may not
    /// mean that anything was solved.
    pub blocked_unused: bool,
}

#[derive(Debug, Default)]
struct Episode {
    since: Option<Instant>,
    /// Shown, or already visible to the user when it came due.
    handled: bool,
}

impl Episode {
    fn due(&self, now: Instant, after: Duration) -> bool {
        !self.handled && self.since.is_some_and(|since| now - since >= after)
    }
}

#[derive(Debug, Default)]
pub struct Alerts {
    last_step: Option<Instant>,
    last_alert: Option<Instant>,
    /// Protection worked before, so losing it is news.
    was_working: bool,
    down: Episode,
    limited: Episode,
    connect_handled: bool,
    /// The problem the user was told about and that is still open.
    reported: Option<Alert>,
    /// Since when that problem looks solved.
    back: Option<Instant>,
}

impl Alerts {
    /// How long to wait before looking again.
    pub fn next_check(&self, now: Instant) -> Duration {
        let deciding = !self.down.handled
            && self
                .down
                .since
                .is_some_and(|since| now - since < CLOSE_WATCH);
        if deciding || self.back.is_some() {
            CHECK_CLOSELY
        } else {
            CHECK_IDLE
        }
    }

    pub fn step(&mut self, now: Instant, seen: Observation) -> Option<Alert> {
        let slept = self
            .last_step
            .replace(now)
            .is_some_and(|last| now - last > SLEEP_GAP);
        if slept {
            for episode in [&mut self.down, &mut self.limited] {
                episode.since = episode.since.map(|_| now);
            }
            self.back = self.back.map(|_| now);
        }
        if seen.user_acted {
            self.forget_problems();
            self.connect_handled = true;
        }

        self.track(now, seen);
        if let Some(alert) = self.recovered(now, seen) {
            return Some(alert);
        }

        let patience = match seen.health {
            _ if seen.gave_up => Duration::ZERO,
            Health::Connecting | Health::Reconnecting => RECONNECTING_AFTER,
            _ => DOWN_AFTER,
        };
        let due = if self.down.due(now, patience) {
            Alert::Down
        } else if seen.health == Health::Limited && self.limited.due(now, LIMITED_AFTER) {
            Alert::Limited
        } else if seen.connect_failed
            && !self.connect_handled
            && !seen.health.working()
            && seen.online
        {
            Alert::ConnectFailed
        } else {
            return None;
        };
        // Within the interval the problem stays due: one that outlasts it is
        // still reported. A core that gave up stays down until the user acts, so
        // it cannot repeat and is not held back.
        let is_final = due == Alert::Down && seen.gave_up;
        if !seen.quiet
            && !is_final
            && self
                .last_alert
                .is_some_and(|last| now - last < ALERT_INTERVAL)
        {
            return None;
        }
        match due {
            Alert::Down => self.down.handled = true,
            Alert::Limited => self.limited.handled = true,
            _ => self.connect_handled = true,
        }
        if seen.quiet {
            return None;
        }
        self.last_alert = Some(now);
        if due != Alert::ConnectFailed {
            self.reported = Some(due);
        }
        Some(due)
    }

    fn track(&mut self, now: Instant, seen: Observation) {
        if seen.health.working() {
            self.was_working = true;
            self.connect_handled = true;
            self.down = Episode::default();
        } else if !seen.wanted {
            self.was_working = false;
            self.forget_problems();
        } else if self.was_working {
            // Without a network a restart cannot succeed: the clock waits.
            if seen.online {
                self.down.since.get_or_insert(now);
            } else {
                self.down.since = None;
            }
        }
        match seen.health {
            Health::Limited => {
                self.limited.since.get_or_insert(now);
            }
            // A search neither starts nor ends a limited spell.
            Health::Connecting | Health::Reconnecting | Health::Searching => {}
            _ => self.limited = Episode::default(),
        }
    }

    fn recovered(&mut self, now: Instant, seen: Observation) -> Option<Alert> {
        let problem = self.reported?;
        let back = match problem {
            Alert::Down => matches!(
                seen.health,
                Health::Protected | Health::Searching | Health::Limited | Health::Vpn
            ),
            _ => matches!(seen.health, Health::Protected | Health::Vpn),
        };
        if !back {
            self.back = None;
            return None;
        }
        if now - *self.back.get_or_insert(now) < RECOVERED_AFTER {
            return None;
        }
        (self.reported, self.back) = (None, None);
        let solved = problem != Alert::Limited || !seen.blocked_unused;
        (solved && !seen.quiet).then_some(Alert::Recovered)
    }

    fn forget_problems(&mut self) {
        self.down = Episode::default();
        self.limited = Episode::default();
        (self.reported, self.back) = (None, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STEP: Duration = Duration::from_secs(2);

    /// Feeds one observation per step and collects what was shown.
    struct Timeline {
        alerts: Alerts,
        now: Instant,
        seen: Observation,
        shown: Vec<Alert>,
    }

    impl Timeline {
        fn new() -> Self {
            Self {
                alerts: Alerts::default(),
                now: Instant::now(),
                seen: Observation {
                    health: Health::Off,
                    wanted: false,
                    gave_up: false,
                    online: true,
                    quiet: false,
                    user_acted: false,
                    connect_failed: false,
                    blocked_unused: false,
                },
                shown: Vec::new(),
            }
        }

        fn protected() -> Self {
            let mut line = Self::new();
            line.run(Health::Protected, true, 60);
            line
        }

        fn run(&mut self, health: Health, wanted: bool, seconds: u64) -> &mut Self {
            (self.seen.health, self.seen.wanted) = (health, wanted);
            for _ in 0..seconds.div_ceil(STEP.as_secs()) {
                self.now += STEP;
                self.shown.extend(self.alerts.step(self.now, self.seen));
                self.seen.user_acted = false;
            }
            self
        }

        fn sleep(&mut self, seconds: u64) -> &mut Self {
            self.now += Duration::from_secs(seconds);
            self
        }

        #[track_caller]
        fn expect(&self, want: &[Alert]) {
            assert_eq!(self.shown, want);
        }
    }

    // Shown.

    #[test]
    fn lost_protection_is_reported_once() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 20).expect(&[]);
        line.run(Health::Off, true, 2).expect(&[Alert::Down]);
        line.run(Health::Off, true, 3 * 3600).expect(&[Alert::Down]);
    }

    #[test]
    fn giving_up_is_reported_without_waiting() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 6).expect(&[]);
        line.seen.gave_up = true;
        line.run(Health::Off, true, 2).expect(&[Alert::Down]);
        line.run(Health::Off, true, 3 * 3600).expect(&[Alert::Down]);
    }

    #[test]
    fn giving_up_is_not_held_back_by_an_earlier_problem() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 30)
            .run(Health::Protected, true, 60)
            .run(Health::Off, true, 6)
            .expect(&[Alert::Down, Alert::Recovered]);
        line.seen.gave_up = true;
        line.run(Health::Off, true, 3600)
            .expect(&[Alert::Down, Alert::Recovered, Alert::Down]);
    }

    #[test]
    fn giving_up_stays_silent_when_the_user_sees_it() {
        let mut line = Timeline::protected();
        (line.seen.gave_up, line.seen.quiet) = (true, true);
        line.run(Health::Off, true, 10);
        line.seen.quiet = false;
        line.run(Health::Off, true, 3600).expect(&[]);
    }

    #[test]
    fn a_reconnection_in_progress_gets_more_time() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 6)
            .run(Health::Connecting, true, 22)
            .run(Health::Protected, true, 600)
            .expect(&[]);
    }

    #[test]
    fn every_way_of_being_down_counts() {
        for health in [
            Health::Off,
            Health::Broken,
            Health::Connecting,
            Health::Reconnecting,
        ] {
            let mut line = Timeline::protected();
            line.run(health, true, 60).expect(&[Alert::Down]);
        }
    }

    #[test]
    fn lasting_limited_protection_is_reported_once() {
        let mut line = Timeline::protected();
        line.run(Health::Limited, true, 170).expect(&[]);
        line.run(Health::Limited, true, 3 * 3600)
            .expect(&[Alert::Limited]);
    }

    #[test]
    fn reconnecting_does_not_restart_the_limited_clock() {
        let mut line = Timeline::protected();
        for _ in 0..4 {
            line.run(Health::Limited, true, 50)
                .run(Health::Reconnecting, true, 10);
        }
        line.expect(&[Alert::Limited]);
    }

    #[test]
    fn failed_launch_connection_is_reported_once() {
        let mut line = Timeline::new();
        line.run(Health::Off, false, 40).expect(&[]);
        line.seen.connect_failed = true;
        line.run(Health::Off, false, 3 * 3600)
            .expect(&[Alert::ConnectFailed]);
    }

    #[test]
    fn recovery_is_shown_only_after_a_reported_problem() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 60)
            .run(Health::Protected, true, 600)
            .expect(&[Alert::Down, Alert::Recovered]);

        let mut line = Timeline::protected();
        line.run(Health::Limited, true, 400)
            .run(Health::Protected, true, 600)
            .expect(&[Alert::Limited, Alert::Recovered]);
    }

    #[test]
    fn leaving_a_blocked_service_is_not_a_recovery() {
        let mut line = Timeline::protected();
        line.run(Health::Limited, true, 400);
        line.seen.blocked_unused = true;
        line.run(Health::Protected, true, 600)
            .expect(&[Alert::Limited]);
        // Coming back from an outage is news even then.
        line.run(Health::Off, true, 600)
            .run(Health::Protected, true, 600)
            .expect(&[Alert::Limited, Alert::Down, Alert::Recovered]);
    }

    #[test]
    fn only_services_in_use_are_named() {
        let seen = status(serde_json::json!({"network": {"groups": [
            {"id": "chat", "label": "Chat", "kind": "persistent", "unreachable": true, "impact": "down"},
            {"id": "games", "kind": "persistent", "unreachable": true, "impact": "down"},
            {"id": "talk", "label": "Talk", "kind": "persistent", "unreachable": true, "impact": "partial"},
            {"id": "news", "label": "News", "kind": "crisis", "unreachable": true},
        ]}}));
        assert_eq!(down_services(&seen), ["Chat", "games"]);
        assert!(!blocked_unused(&seen));
        let unused = status(serde_json::json!({"network": {"groups": [
            {"id": "chat", "label": "Chat", "kind": "persistent", "unreachable": true},
        ]}}));
        assert!(down_services(&unused).is_empty() && blocked_unused(&unused));
        assert!(down_services(&status(serde_json::json!({}))).is_empty());
    }

    #[test]
    fn recovery_waits_until_protection_holds() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 30);
        for _ in 0..5 {
            line.run(Health::Protected, true, 6)
                .run(Health::Off, true, 10);
        }
        line.expect(&[Alert::Down]);
        line.run(Health::Protected, true, 20)
            .expect(&[Alert::Down, Alert::Recovered]);
    }

    #[test]
    fn close_checks_end_when_there_is_nothing_to_decide() {
        let mut line = Timeline::protected();
        assert_eq!(line.alerts.next_check(line.now), CHECK_IDLE);
        line.run(Health::Off, true, 4);
        assert_eq!(line.alerts.next_check(line.now), CHECK_CLOSELY);
        line.run(Health::Off, true, 60);
        assert_eq!(line.alerts.next_check(line.now), CHECK_IDLE);
        line.run(Health::Protected, true, 4);
        assert_eq!(line.alerts.next_check(line.now), CHECK_CLOSELY);
        line.run(Health::Protected, true, 20);
        assert_eq!(line.alerts.next_check(line.now), CHECK_IDLE);

        // Held back by the interval: no close watch for a quarter of an hour.
        line.run(Health::Off, true, 120);
        assert_eq!(line.alerts.next_check(line.now), CHECK_IDLE);

        let mut line = Timeline::protected();
        line.seen.online = false;
        line.run(Health::Off, true, 10);
        assert_eq!(line.alerts.next_check(line.now), CHECK_IDLE);
    }

    // Not shown.

    #[test]
    fn user_connecting_and_disconnecting_is_silent() {
        let mut line = Timeline::new();
        line.seen.user_acted = true;
        line.run(Health::Connecting, false, 40)
            .run(Health::Protected, true, 600);
        line.seen.user_acted = true;
        line.run(Health::Off, false, 3600).expect(&[]);
    }

    #[test]
    fn smooth_startup_is_silent() {
        let mut line = Timeline::new();
        line.run(Health::Off, false, 20)
            .run(Health::Connecting, false, 40)
            .run(Health::Protected, true, 3600)
            .expect(&[]);
    }

    #[test]
    fn quitting_updating_and_shutting_down_are_silent() {
        // All three stop the core in an orderly way, which clears the mark.
        let mut line = Timeline::protected();
        line.run(Health::Off, false, 3600).expect(&[]);
    }

    #[test]
    fn short_reconnection_is_silent() {
        for health in [Health::Reconnecting, Health::Off, Health::Broken] {
            let mut line = Timeline::protected();
            line.run(health, true, 18)
                .run(Health::Protected, true, 600)
                .expect(&[]);
        }
    }

    #[test]
    fn time_asleep_does_not_count() {
        let mut line = Timeline::protected();
        line.run(Health::Reconnecting, true, 10)
            .sleep(8 * 3600)
            .run(Health::Reconnecting, true, 20)
            .run(Health::Protected, true, 600)
            .expect(&[]);
        line.run(Health::Limited, true, 60)
            .sleep(8 * 3600)
            .run(Health::Limited, true, 150)
            .run(Health::Protected, true, 600)
            .expect(&[]);
    }

    #[test]
    fn missing_internet_is_silent() {
        let mut line = Timeline::protected();
        line.run(Health::Offline, true, 3600)
            .run(Health::Protected, true, 60)
            .expect(&[]);

        // Without a route a restart cannot succeed; the clock starts when the
        // network is back.
        line.seen.online = false;
        line.run(Health::Off, true, 3600).expect(&[]);
        line.seen.online = true;
        line.run(Health::Off, true, 18).expect(&[]);
        line.run(Health::Off, true, 10).expect(&[Alert::Down]);

        let mut line = Timeline::new();
        (line.seen.online, line.seen.connect_failed) = (false, true);
        line.run(Health::Off, false, 3600).expect(&[]);
    }

    #[test]
    fn visible_panel_and_switched_off_setting_are_silent() {
        let mut line = Timeline::protected();
        line.seen.quiet = true;
        line.run(Health::Off, true, 60)
            .run(Health::Protected, true, 60)
            .run(Health::Limited, true, 400);
        // The user has seen it: closing the panel does not bring it up again.
        line.seen.quiet = false;
        line.run(Health::Limited, true, 3600)
            .run(Health::Protected, true, 60)
            .expect(&[]);

        let mut line = Timeline::new();
        (line.seen.quiet, line.seen.connect_failed) = (true, true);
        line.run(Health::Off, false, 60).expect(&[]);
    }

    #[test]
    fn repair_by_the_user_is_not_announced() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 60);
        line.seen.user_acted = true;
        line.run(Health::Connecting, true, 20)
            .run(Health::Protected, true, 600)
            .expect(&[Alert::Down]);
    }

    // Repetition.

    #[test]
    fn flapping_is_reported_at_most_once_per_interval() {
        let mut line = Timeline::protected();
        for _ in 0..7 {
            line.run(Health::Off, true, 60)
                .run(Health::Protected, true, 60);
        }
        // Seven drops in fourteen minutes.
        line.expect(&[Alert::Down, Alert::Recovered]);
    }

    #[test]
    fn a_later_problem_that_lasts_is_still_reported() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 60)
            .run(Health::Protected, true, 60)
            .run(Health::Off, true, 600)
            .expect(&[Alert::Down, Alert::Recovered]);
        line.run(Health::Off, true, 3600)
            .expect(&[Alert::Down, Alert::Recovered, Alert::Down]);
    }

    fn status(value: serde_json::Value) -> Status {
        let mut full = serde_json::json!({
            "state": "active", "protection": true, "summary": "",
            "network": { "mode": "selective", "healthy": true },
        });
        full.as_object_mut()
            .unwrap()
            .extend(value.as_object().unwrap().clone());
        serde_json::from_value(full).unwrap()
    }

    #[test]
    fn searching_for_a_path_is_never_news() {
        let mut line = Timeline::protected();
        line.run(Health::Searching, true, 600)
            .run(Health::Protected, true, 600)
            .expect(&[]);
        // Repeated attempts of a limited session do not restart its clock, and
        // the alert waits for the attempt to end.
        line.run(Health::Limited, true, 100)
            .run(Health::Searching, true, 100)
            .expect(&[]);
        line.run(Health::Limited, true, 4).expect(&[Alert::Limited]);
        line.run(Health::Searching, true, 60)
            .run(Health::Limited, true, 600)
            .expect(&[Alert::Limited]);
    }

    #[test]
    fn the_users_own_vpn_is_never_news() {
        let mut line = Timeline::protected();
        line.run(Health::Vpn, true, 3600)
            .run(Health::Protected, true, 600)
            .expect(&[]);
        // It ends a limited spell, and protection that returns next to it is back.
        line.run(Health::Limited, true, 170)
            .run(Health::Vpn, true, 60)
            .run(Health::Limited, true, 170)
            .expect(&[]);
        line.run(Health::Off, true, 60)
            .run(Health::Vpn, true, 600)
            .expect(&[Alert::Down, Alert::Recovered]);
    }

    #[test]
    fn protection_that_returns_searching_is_back() {
        let mut line = Timeline::protected();
        line.run(Health::Off, true, 60)
            .run(Health::Searching, true, 30)
            .run(Health::Protected, true, 600)
            .expect(&[Alert::Down, Alert::Recovered]);
    }

    #[test]
    fn health_matches_the_panel() {
        use serde_json::json;
        assert_eq!(Health::of(None), Health::Off);
        for (value, want) in [
            (json!({}), Health::Protected),
            (
                json!({"state": "stopped", "protection": false}),
                Health::Off,
            ),
            (json!({"state": "stopping"}), Health::Off),
            (
                json!({"state": "starting", "protection": false}),
                Health::Connecting,
            ),
            (
                json!({"network": {"reason": "dns_not_steered"}}),
                Health::Limited,
            ),
            (
                json!({"network": {"reason": "group_unreachable"}}),
                Health::Limited,
            ),
            (json!({"network": {"reason": "offline"}}), Health::Offline),
            (json!({"network": {"reason": "vpn_active"}}), Health::Vpn),
            (json!({"network": {"reason": "vpn_dns"}}), Health::Vpn),
            (
                json!({"state": "stopped", "protection": false, "network": {"reason": "vpn_active"}}),
                Health::Off,
            ),
            (
                json!({"state": "degraded", "last_error": "x", "network": {"reason": "component_unavailable"}}),
                Health::Broken,
            ),
            (
                json!({"state": "stopped", "protection": false, "transition": "network_heal"}),
                Health::Reconnecting,
            ),
            (json!({"transition": "path_search"}), Health::Searching),
            (
                json!({"transition": "path_search", "network": {"reason": "group_unreachable"}}),
                Health::Searching,
            ),
            (
                json!({"transition": "path_search", "network": {"reason": "offline"}}),
                Health::Offline,
            ),
            (
                json!({"state": "stopped", "protection": false, "transition": "path_search"}),
                Health::Off,
            ),
            (
                json!({"transition": "transport_recovery", "network": {"reason": "recovering"}}),
                Health::Reconnecting,
            ),
            (
                json!({"transition": "transport_recovery", "network": {"reason": "group_unreachable"}}),
                Health::Limited,
            ),
            (
                json!({"transition": "transport_recovery", "tunnel": {"up": false}, "network": {"reason": "group_unreachable"}}),
                Health::Reconnecting,
            ),
        ] {
            assert_eq!(Health::of(Some(&status(value.clone()))), want, "{value}");
        }
    }
}
