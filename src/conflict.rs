// SPDX-License-Identifier: EUPL-1.2

//! Whether tunnels can run side by side.
//!
//! Two things collide between openfortivpn instances:
//!
//! - **DNS.** Without systemd-resolved each instance writes its name servers into
//!   `/etc/resolv.conf` and restores its own copy on exit, so the tunnels overwrite each other.
//!   With resolved (`/etc/resolv.conf` is its stub), openfortivpn's `resolvconf` call lands per
//!   interface and each tunnel keeps its own servers (verified 2026-12-01).
//! - **Routes.** A tunnel that routes all traffic (a default route, or openfortivpn's two
//!   half-internet routes) also takes the other tunnels' traffic.

use std::path::Path;

/// Where systemd-resolved keeps the `resolv.conf` files it manages.
const RESOLVED_DIR: &str = "/run/systemd/resolve/";

/// Whether DNS is managed per interface: `/etc/resolv.conf` is one of systemd-resolved's.
pub fn dns_per_interface() -> bool {
    std::fs::canonicalize("/etc/resolv.conf").is_ok_and(|path| is_resolved_file(&path))
}

fn is_resolved_file(path: &Path) -> bool {
    path.starts_with(RESOLVED_DIR)
}

/// The interfaces among `tunnels` that route all IPv4 traffic, from `/proc/net/route`.
pub fn full_tunnels(tunnels: &[&str]) -> Vec<String> {
    match std::fs::read_to_string("/proc/net/route") {
        Ok(table) => full_tunnels_in(&table, tunnels),
        Err(err) => {
            tracing::warn!(%err, "could not read the routing table");
            Vec::new()
        }
    }
}

/// The interfaces among `tunnels` with a route whose prefix is at most /1: a default route,
/// or one of the two halves openfortivpn uses instead (`half-internet-routes`).
///
/// `/proc/net/route` has a header line, then `Iface Destination Gateway Flags RefCnt Use
/// Metric Mask ...` with addresses and masks as hex in host byte order. The prefix length is
/// the number of bits set in the mask, whatever the byte order.
fn full_tunnels_in(table: &str, tunnels: &[&str]) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(iface), Some(mask)) = (fields.first(), fields.get(7)) else {
            continue;
        };
        let Ok(mask) = u32::from_str_radix(mask, 16) else {
            continue;
        };
        if mask.count_ones() <= 1 && tunnels.contains(iface) && !found.iter().any(|f| f == iface) {
            found.push((*iface).to_owned());
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";

    fn route(iface: &str, dest: &str, mask: &str) -> String {
        format!("{iface}\t{dest}\t00000000\t0001\t0\t0\t0\t{mask}\t0\t0\t0\n")
    }

    #[test]
    fn split_tunnels_are_not_full() {
        // From the two tunnels tested on 2026-12-01: host routes and /12 to /24 networks.
        let table = format!(
            "{HEADER}{}{}{}{}",
            route("enp1s0", "00000000", "00000000"),
            route("ppp0", "4746320A", "FFFFFFFF"),
            route("ppp1", "000010AC", "0000F0FF"),
            route("ppp1", "0045A8C0", "00FFFFFF"),
        );
        assert_eq!(
            full_tunnels_in(&table, &["ppp0", "ppp1"]),
            Vec::<String>::new()
        );
        // The LAN's default route is not a tunnel's.
        assert_eq!(full_tunnels_in(&table, &["enp1s0"]), ["enp1s0"]);
    }

    #[test]
    fn default_and_half_internet_routes_are_full() {
        let table = format!(
            "{HEADER}{}{}{}",
            route("ppp0", "00000000", "00000000"),
            route("ppp1", "00000000", "00000080"),
            route("ppp1", "00000080", "00000080"),
        );
        assert_eq!(full_tunnels_in(&table, &["ppp0", "ppp1"]), ["ppp0", "ppp1"]);
        assert_eq!(full_tunnels_in(&table, &["ppp1"]), ["ppp1"]);
    }

    #[test]
    fn malformed_lines_are_skipped() {
        let table = format!("{HEADER}ppp0\t00000000\nppp0 x x x x x x zz\n");
        assert_eq!(full_tunnels_in(&table, &["ppp0"]), Vec::<String>::new());
        assert_eq!(full_tunnels_in("", &["ppp0"]), Vec::<String>::new());
    }

    #[test]
    fn resolved_files() {
        assert!(is_resolved_file(Path::new(
            "/run/systemd/resolve/stub-resolv.conf"
        )));
        assert!(is_resolved_file(Path::new(
            "/run/systemd/resolve/resolv.conf"
        )));
        assert!(!is_resolved_file(Path::new("/etc/resolv.conf")));
        assert!(!is_resolved_file(Path::new(
            "/run/NetworkManager/resolv.conf"
        )));
    }
}
