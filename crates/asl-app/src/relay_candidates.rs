pub const RELAY_SELECTION_ORDER: [&str; 4] = [
    "direct_or_self_hosted",
    "previous_successful",
    "recommended",
    "user_supplied_after_failure",
];

pub const RELAY_SELECTION_RULE: &str = "Prefer direct or self-hosted connectivity, then reuse the last successful relay reservations, then try the stable recommended pool. If all fail, report the route failure and wait for both users to authorize and verify a new relay endpoint; do not silently rotate to unrelated public nodes.";

/// Public Circuit Relay v2 endpoints verified with a successful reservation
/// from the current mainland-China network on 2026-12-06.
///
/// These are fallbacks, not ASL-operated infrastructure and not an uptime
/// promise. Direct/self-hosted connectivity and the profile's own successful
/// reservations remain preferred.
pub const VERIFIED_FALLBACK_RELAYS: &[&str] = &[
    "/ip4/70.53.37.143/tcp/4001/p2p/12D3KooWLghRj2oKZE3aa9WggQ65wxyaooAriDQi4rzTsKpLoPLb",
    "/ip4/65.109.63.138/tcp/4001/p2p/12D3KooWSQ2PRZzQnnQNenHGjFJ3yVBgFooJVpEzE9PSYn3twodw",
    "/ip4/65.109.91.146/tcp/4001/p2p/12D3KooWRwtWTZcMsns2WMvLRZ5CCi3S2JHNchZKhr2DR8tVzyX7",
    "/ip4/65.109.58.78/tcp/4001/p2p/12D3KooWRtd14yHa2WXSsPFbaqdyEcH5mU9NFEYArjpMZwyrC9jY",
    "/ip4/37.27.69.20/tcp/4001/p2p/12D3KooWAotSNpK1E2dYfLBaV3Ye6xN1j9obNiDJa4NzVVWbqG89",
    "/ip4/128.140.78.111/tcp/4001/p2p/12D3KooWKCKFAy9dxU8b2MV9CRPXuUEK2X3MyAxx76frqM2bSqFi",
    "/ip4/51.89.173.10/tcp/4001/p2p/12D3KooWM2Zf56P9z5bLcCEQeyT1hH9DYWNi6UvPqfHxgjFugvoz",
    "/ip4/23.244.118.61/tcp/4001/p2p/12D3KooWEncW2AjjdqbefN6rRDx5CmeZHW1J3qd9vbo7jUPWSoYH",
    "/ip4/38.9.96.214/tcp/4001/p2p/12D3KooWEq2t35CqE13vT8GAZrY8oqUnaMBuqWafEJe54DKbXimM",
    "/ip4/5.255.64.138/tcp/4001/p2p/12D3KooWQYyD2QQXzztLdjhV8neUYQcerpeQxxs8RWFzWKuRhXeA",
    "/ip4/45.154.33.95/tcp/4001/p2p/12D3KooWRwUwXWzdDeRwADVN745RLMev9PwxrTzgegLw7KQoP1tx",
    "/ip4/87.186.13.243/tcp/4001/p2p/12D3KooWJ2JrnFhe4xw32wWCYsnKAtx2rnTMaPuVMPnKPkr7bATP",
    "/ip4/82.23.146.188/tcp/4001/p2p/12D3KooWRunELEmQo33ETPQceZ6ErPvAHBELssZSuKoWneHWGniS",
    "/ip4/65.109.65.217/tcp/4001/p2p/12D3KooWLB6wMdfcFgxREPwDPKLjg5BNVs2dXFM237dDPULhARAP",
    "/ip4/192.158.230.95/tcp/4001/p2p/12D3KooWGC8hd9V4E88MUDDoxuw27PyaVQAr8hyJn7t6LcT6W8eZ",
    "/ip4/46.243.182.166/tcp/4001/p2p/12D3KooWMxF6PweqegVoG9GQ8UzMK4pWVs82QBjgykKuikyzCA4b",
    "/ip4/38.9.96.209/tcp/4001/p2p/12D3KooWMjCyVG82gHETor8TG9BRMLCGxS2BKT3Gei3QP7KZ4ZKV",
    "/ip4/209.205.106.94/tcp/17380/p2p/12D3KooWNvvxo3okofR9reJ8QVXjkjTfAfEuV3odXFmVYEH2CEfd",
    "/ip4/3.21.76.96/tcp/4001/p2p/12D3KooWJfidPvRuJ21ywkMAos7coGr9VZbYdxD1TdyMRMiC2BPX",
    "/ip4/65.109.146.36/tcp/4001/p2p/12D3KooWD7HEpboFZNTEpqn72CAebb6c5hYHUjHcLFprpYovrdDG",
    "/ip4/37.27.126.25/tcp/4001/p2p/12D3KooWMBcT4eyJZZFt3H4b7MTjufZC82nTXmnhvGAZrpQkkoHa",
    "/ip4/65.108.65.82/tcp/4001/p2p/12D3KooWM8Nb64RzU3RdAEzTfXMxcEU8cukiazx6hzhEEBNDiSGw",
    "/ip4/65.21.90.217/tcp/4001/p2p/12D3KooW9ySGMJtJ9Qa4LvN1ErUEM2qxv1ZANXW7Mr9XjR8bd5BK",
    "/ip4/72.60.71.131/tcp/4001/p2p/12D3KooWPYggBzPT94agrdSEy9DQ9cePCMGzTDSHpqBSWv7Q5UwD",
];

pub const MAX_ACTIVE_VERIFIED_RELAYS: usize = 16;
pub const MAX_REMEMBERED_RELAYS: usize = 4;

/// Stable rendezvous order. Do not randomize this list: independent clients
/// must reserve an overlapping relay set before exchanging fresh addresses.
pub fn active_recommended_relays() -> impl Iterator<Item = &'static str> {
    VERIFIED_FALLBACK_RELAYS
        .iter()
        .copied()
        .take(MAX_ACTIVE_VERIFIED_RELAYS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn fallback_relays_are_unique_valid_peer_bound_endpoints() {
        assert_eq!(VERIFIED_FALLBACK_RELAYS.len(), 24);
        assert_eq!(
            active_recommended_relays().count(),
            MAX_ACTIVE_VERIFIED_RELAYS
        );
        let mut peers = HashSet::new();
        for address in VERIFIED_FALLBACK_RELAYS {
            let bytes = asl_net::relay::relay_endpoint_config(address).unwrap();
            let address = asl_net::relay::parse_relay_endpoint_bytes(bytes).unwrap();
            let endpoint = asl_net::relay::parse_relay_endpoint(&address).unwrap();
            assert!(peers.insert(endpoint.peer_id), "duplicate relay peer id");
        }
    }
}
