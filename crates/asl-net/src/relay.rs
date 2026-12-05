use std::{io, net::SocketAddr, str::FromStr, time::Duration};

use libp2p::{
    Multiaddr, SwarmBuilder,
    futures::StreamExt,
    identify,
    identity::{Keypair, PeerId},
    kad, noise, relay, request_response,
    swarm::{NetworkBehaviour, Swarm, SwarmEvent},
    tcp, yamux,
};

use crate::transport::{TransportKind, socket_endpoint};
use crate::{
    address_policy::{AddressPolicy, validate_multiaddr},
    blob_store::BlobStore,
    codec::{BLOB_PROTOCOL, BlobCodec, BlobOperation, BlobRequest, BlobResponse, BlobStatus},
    dht::BoundedRecordStore,
};

const MAX_RELAY_LISTENERS: usize = 16;
pub const MAX_RELAY_ENDPOINT_BYTES: usize = 512;
const MAX_BLOB_CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayServerLimits {
    pub max_reservations: usize,
    pub max_reservations_per_peer: usize,
    pub reservation_duration: Duration,
    pub max_circuits: usize,
    pub max_circuits_per_peer: usize,
    pub max_circuit_duration: Duration,
    pub max_circuit_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayEndpoint {
    pub peer_id: PeerId,
    pub address: Multiaddr,
    pub transport: TransportKind,
    pub socket: SocketAddr,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayRoute {
    pub endpoint: RelayEndpoint,
    pub target_peer_id: Option<PeerId>,
}

impl Default for RelayServerLimits {
    fn default() -> Self {
        Self {
            max_reservations: 128,
            max_reservations_per_peer: 4,
            reservation_duration: Duration::from_secs(60 * 60),
            max_circuits: 64,
            max_circuits_per_peer: 4,
            max_circuit_duration: Duration::from_secs(5 * 60),
            max_circuit_bytes: 128 * 1024 * 1024,
        }
    }
}

impl RelayServerLimits {
    pub fn validate(self) -> io::Result<Self> {
        if self.max_reservations == 0
            || self.max_reservations_per_peer == 0
            || self.max_reservations_per_peer > self.max_reservations
            || self.reservation_duration.is_zero()
            || self.reservation_duration.as_secs() > u32::MAX as u64
            || self.max_circuits == 0
            || self.max_circuits_per_peer == 0
            || self.max_circuits_per_peer > self.max_circuits
            || self.max_circuit_duration.is_zero()
            || self.max_circuit_duration.as_secs() > u32::MAX as u64
            || self.max_circuit_bytes == 0
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(self)
    }

    fn into_libp2p_config(self) -> io::Result<relay::Config> {
        let limits = self.validate()?;
        Ok(relay::Config {
            max_reservations: limits.max_reservations,
            max_reservations_per_peer: limits.max_reservations_per_peer,
            reservation_duration: limits.reservation_duration,
            max_circuits: limits.max_circuits,
            max_circuits_per_peer: limits.max_circuits_per_peer,
            max_circuit_duration: limits.max_circuit_duration,
            max_circuit_bytes: limits.max_circuit_bytes,
            ..relay::Config::default()
        })
    }
}

#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "RelayServerEvent")]
struct RelayServerBehaviour {
    relay: relay::Behaviour,
    identify: identify::Behaviour,
    dht: kad::Behaviour<BoundedRecordStore>,
    blob: request_response::Behaviour<BlobCodec>,
}

#[derive(Debug)]
enum RelayServerEvent {
    Relay,
    Identify(Box<identify::Event>),
    Kad,
    Blob(request_response::Event<BlobRequest, BlobResponse>),
}

impl From<relay::Event> for RelayServerEvent {
    fn from(_: relay::Event) -> Self {
        Self::Relay
    }
}

impl From<identify::Event> for RelayServerEvent {
    fn from(value: identify::Event) -> Self {
        Self::Identify(Box::new(value))
    }
}

impl From<kad::Event> for RelayServerEvent {
    fn from(_: kad::Event) -> Self {
        Self::Kad
    }
}

impl From<request_response::Event<BlobRequest, BlobResponse>> for RelayServerEvent {
    fn from(value: request_response::Event<BlobRequest, BlobResponse>) -> Self {
        Self::Blob(value)
    }
}

pub struct RelayServer {
    swarm: Swarm<RelayServerBehaviour>,
    listeners: usize,
    blob_store: Option<BlobStore>,
    blob_cleanup_interval: Option<Duration>,
}

impl RelayServer {
    pub fn new(identity: Keypair, limits: RelayServerLimits) -> io::Result<Self> {
        let relay_config = limits.into_libp2p_config()?;
        let peer_id = identity.public().to_peer_id();
        let dht_store = BoundedRecordStore::new(peer_id);
        let dht_config = kad::Config::new(libp2p::StreamProtocol::new("/asl/kad/1.0.0"));
        let swarm = SwarmBuilder::with_existing_identity(identity)
            .with_tokio()
            .with_tcp(
                tcp::Config::default(),
                noise::Config::new,
                yamux::Config::default,
            )
            .map_err(io::Error::other)?
            .with_quic()
            .with_behaviour(|key| {
                let mut dht = kad::Behaviour::with_config(peer_id, dht_store, dht_config);
                dht.set_mode(Some(kad::Mode::Server));
                RelayServerBehaviour {
                    relay: relay::Behaviour::new(peer_id, relay_config),
                    identify: identify::Behaviour::new(
                        identify::Config::new("/asl/identify/1.0.0".to_owned(), key.public())
                            .with_agent_version(format!("asl-infra/{}", env!("CARGO_PKG_VERSION"))),
                    ),
                    dht,
                    blob: request_response::Behaviour::with_codec(
                        BlobCodec,
                        [(BLOB_PROTOCOL, request_response::ProtocolSupport::Full)],
                        request_response::Config::default(),
                    ),
                }
            })
            .map_err(io::Error::other)?
            .build();
        Ok(Self {
            swarm,
            listeners: 0,
            blob_store: None,
            blob_cleanup_interval: None,
        })
    }

    pub fn enable_blob_store(
        &mut self,
        root: impl AsRef<std::path::Path>,
        byte_quota: u64,
        ttl: Duration,
    ) -> Result<(), crate::blob_store::BlobStoreError> {
        if ttl.is_zero() {
            return Err(crate::blob_store::BlobStoreError::Io(io::Error::from(
                io::ErrorKind::InvalidInput,
            )));
        }
        self.blob_store = Some(BlobStore::open(root, byte_quota, ttl)?);
        self.blob_cleanup_interval = Some(ttl.min(MAX_BLOB_CLEANUP_INTERVAL));
        Ok(())
    }

    pub fn peer_id(&self) -> PeerId {
        self.swarm.local_peer_id().to_owned()
    }

    pub fn listen(&mut self, kind: TransportKind, address: SocketAddr) -> io::Result<()> {
        if self.listeners >= MAX_RELAY_LISTENERS {
            return Err(io::Error::other("relay listener limit reached"));
        }
        let endpoint = socket_endpoint(kind, address)?;
        self.swarm
            .listen_on(endpoint)
            .map_err(|_| io::Error::other("cannot bind relay listener"))?;
        self.listeners += 1;
        Ok(())
    }

    pub fn add_external_address(
        &mut self,
        kind: TransportKind,
        address: SocketAddr,
    ) -> io::Result<()> {
        if address.port() == 0
            || address.ip().is_unspecified()
            || address.ip().is_multicast()
            || matches!(address.ip(), std::net::IpAddr::V4(ip) if ip.is_broadcast())
            || matches!(address.ip(), std::net::IpAddr::V6(ip) if ip.is_unicast_link_local())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.swarm
            .add_external_address(socket_endpoint(kind, address)?);
        Ok(())
    }

    pub async fn next_event(&mut self) -> io::Result<Multiaddr> {
        let mut cleanup_interval = tokio::time::interval(
            self.blob_cleanup_interval
                .unwrap_or(MAX_BLOB_CLEANUP_INTERVAL),
        );
        cleanup_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                event = self.swarm.select_next_some() => {
                    match event {
                        SwarmEvent::Behaviour(RelayServerEvent::Identify(event)) => {
                            if let identify::Event::Received { peer_id, info, .. } = *event {
                                self.add_identified_peer(peer_id, info);
                            }
                        }
                        SwarmEvent::Behaviour(RelayServerEvent::Blob(
                            request_response::Event::Message {
                                message:
                                    request_response::Message::Request {
                                        request, channel, ..
                                    },
                                ..
                            },
                        )) => {
                            let response = self.handle_blob_request(request);
                            let _ = self
                                .swarm
                                .behaviour_mut()
                                .blob
                                .send_response(channel, response);
                        }
                        SwarmEvent::NewListenAddr { mut address, .. } => {
                            if matches!(
                                address.iter().last(),
                                Some(libp2p::multiaddr::Protocol::P2p(peer_id))
                                    if peer_id == self.peer_id()
                            ) {
                                address.pop();
                            }
                            if let Ok((kind, socket)) =
                                parse_relay_listen_multiaddr(&address.to_string())
                                && !socket.ip().is_unspecified()
                            {
                                self.add_external_address(kind, socket)?;
                            }
                            return Ok(address);
                        }
                        SwarmEvent::ListenerError { .. } | SwarmEvent::ListenerClosed { .. } => {
                            return Err(io::Error::other("relay listener stopped"));
                        }
                        SwarmEvent::Behaviour(RelayServerEvent::Relay)
                        | SwarmEvent::Behaviour(RelayServerEvent::Kad)
                        | SwarmEvent::Behaviour(RelayServerEvent::Blob(_)) => {}
                        _ => {}
                    }
                }
                _ = cleanup_interval.tick(), if self.blob_cleanup_interval.is_some() => {
                    if let Some(store) = self.blob_store.as_mut() {
                        store
                            .cleanup_expired(std::time::SystemTime::now())
                            .map_err(io::Error::other)?;
                    }
                }
            }
        }
    }

    fn add_identified_peer(&mut self, peer_id: PeerId, info: identify::Info) {
        if info.public_key.to_peer_id() != peer_id
            || !info
                .protocols
                .iter()
                .any(|protocol| protocol.as_ref() == "/asl/kad/1.0.0")
        {
            return;
        }
        for mut address in info.listen_addrs {
            match address.iter().last() {
                Some(libp2p::multiaddr::Protocol::P2p(address_peer)) if address_peer == peer_id => {
                }
                Some(libp2p::multiaddr::Protocol::P2p(_)) => continue,
                _ => address.push(libp2p::multiaddr::Protocol::P2p(peer_id)),
            }
            if validate_multiaddr(AddressPolicy::InternetOnly, &peer_id, &address).is_ok() {
                self.swarm
                    .behaviour_mut()
                    .dht
                    .add_address(&peer_id, address);
            }
        }
    }

    fn handle_blob_request(&mut self, request: BlobRequest) -> BlobResponse {
        let mut response = BlobResponse {
            request_id: request.request_id,
            status: BlobStatus::Rejected,
            payload: Vec::new(),
        };
        let Some(store) = self.blob_store.as_mut() else {
            return response;
        };
        match request.operation {
            BlobOperation::Store => {
                let now = std::time::SystemTime::now();
                let Some(expires_at) = unix_millis_to_system_time(request.expires_at_ms) else {
                    return response;
                };
                if store
                    .put(
                        request.blob_id,
                        request.chunk_index,
                        &request.payload,
                        expires_at,
                        now,
                    )
                    .is_ok()
                {
                    response.status = BlobStatus::Stored;
                }
            }
            BlobOperation::Fetch => {
                let now = std::time::SystemTime::now();
                match store.get(request.blob_id, request.chunk_index, now) {
                    Ok(Some(payload)) => {
                        response.status = BlobStatus::Data;
                        response.payload = payload;
                    }
                    Ok(None) => response.status = BlobStatus::NotFound,
                    Err(_) => {}
                }
            }
        }
        response
    }

    pub async fn run(mut self) -> io::Result<()> {
        loop {
            self.next_event().await?;
        }
    }
}

fn unix_millis_to_system_time(value: u64) -> Option<std::time::SystemTime> {
    std::time::UNIX_EPOCH.checked_add(Duration::from_millis(value))
}

pub fn relay_multiaddr(
    relay_peer_id: &PeerId,
    target_peer_id: &PeerId,
    address: SocketAddr,
    kind: TransportKind,
) -> io::Result<Multiaddr> {
    let mut multiaddr = socket_endpoint(kind, address)?;
    multiaddr.push(libp2p::multiaddr::Protocol::P2p(relay_peer_id.to_owned()));
    multiaddr.push(libp2p::multiaddr::Protocol::P2pCircuit);
    multiaddr.push(libp2p::multiaddr::Protocol::P2p(target_peer_id.to_owned()));
    Ok(multiaddr)
}

pub fn parse_relay_endpoint(address: &Multiaddr) -> io::Result<RelayEndpoint> {
    let mut parts = address.iter();
    let ip: std::net::IpAddr = match parts.next() {
        Some(libp2p::multiaddr::Protocol::Ip4(ip)) => ip.into(),
        Some(libp2p::multiaddr::Protocol::Ip6(ip)) => ip.into(),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let (transport, port) = match parts.next() {
        Some(libp2p::multiaddr::Protocol::Tcp(port)) => (TransportKind::Tcp, port),
        Some(libp2p::multiaddr::Protocol::Udp(port))
            if parts.next() == Some(libp2p::multiaddr::Protocol::QuicV1) =>
        {
            (TransportKind::Quic, port)
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let peer_id = match parts.next() {
        Some(libp2p::multiaddr::Protocol::P2p(peer_id)) if parts.next().is_none() => peer_id,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    if port == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip, std::net::IpAddr::V4(address) if address.is_broadcast())
        || matches!(ip, std::net::IpAddr::V6(address) if address.is_unicast_link_local())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    Ok(RelayEndpoint {
        peer_id,
        address: socket_endpoint(transport, SocketAddr::new(ip, port))?
            .with(libp2p::multiaddr::Protocol::P2p(peer_id)),
        transport,
        socket: SocketAddr::new(ip, port),
    })
}

pub fn parse_relay_route(address: &Multiaddr) -> io::Result<RelayRoute> {
    let mut parts = address.iter();
    let ip: std::net::IpAddr = match parts.next() {
        Some(libp2p::multiaddr::Protocol::Ip4(ip)) => ip.into(),
        Some(libp2p::multiaddr::Protocol::Ip6(ip)) => ip.into(),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let (transport, port) = match parts.next() {
        Some(libp2p::multiaddr::Protocol::Tcp(port)) => (TransportKind::Tcp, port),
        Some(libp2p::multiaddr::Protocol::Udp(port))
            if parts.next() == Some(libp2p::multiaddr::Protocol::QuicV1) =>
        {
            (TransportKind::Quic, port)
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let peer_id = match parts.next() {
        Some(libp2p::multiaddr::Protocol::P2p(peer_id)) => peer_id,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    if parts.next() != Some(libp2p::multiaddr::Protocol::P2pCircuit) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let target_peer_id = match parts.next() {
        Some(libp2p::multiaddr::Protocol::P2p(peer_id)) if parts.next().is_none() => Some(peer_id),
        None => None,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    if port == 0
        || ip.is_multicast()
        || matches!(ip, std::net::IpAddr::V4(address) if address.is_broadcast())
        || matches!(ip, std::net::IpAddr::V6(address) if address.is_unicast_link_local())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }

    Ok(RelayRoute {
        endpoint: RelayEndpoint {
            peer_id,
            address: socket_endpoint(transport, SocketAddr::new(ip, port))?
                .with(libp2p::multiaddr::Protocol::P2p(peer_id)),
            transport,
            socket: SocketAddr::new(ip, port),
        },
        target_peer_id,
    })
}

pub fn parse_relay_route_bytes(bytes: Vec<u8>) -> io::Result<RelayRoute> {
    let address = Multiaddr::try_from(bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
    parse_relay_route(&address)
}

pub fn relay_route_address(endpoint: &Multiaddr, target_peer_id: &PeerId) -> io::Result<Multiaddr> {
    let endpoint = parse_relay_endpoint(endpoint)?;
    Ok(endpoint
        .address
        .with(libp2p::multiaddr::Protocol::P2pCircuit)
        .with(libp2p::multiaddr::Protocol::P2p(*target_peer_id)))
}

pub fn relay_endpoint_config(value: &str) -> io::Result<Vec<u8>> {
    if value.len() > MAX_RELAY_ENDPOINT_BYTES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let address = Multiaddr::from_str(value).map_err(|_| io::ErrorKind::InvalidInput)?;
    parse_relay_endpoint(&address)?;
    Ok(address.to_vec())
}

pub fn parse_relay_endpoint_bytes(bytes: Vec<u8>) -> io::Result<Multiaddr> {
    if bytes.is_empty() || bytes.len() > MAX_RELAY_ENDPOINT_BYTES {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let address = Multiaddr::try_from(bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
    parse_relay_endpoint(&address)?;
    Ok(address)
}

pub fn parse_relay_listen_multiaddr(value: &str) -> io::Result<(TransportKind, SocketAddr)> {
    let address = Multiaddr::from_str(value).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut parts = address.iter();
    let ip: std::net::IpAddr = match parts.next() {
        Some(libp2p::multiaddr::Protocol::Ip4(ip)) => ip.into(),
        Some(libp2p::multiaddr::Protocol::Ip6(ip)) => ip.into(),
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let (kind, port) = match parts.next() {
        Some(libp2p::multiaddr::Protocol::Tcp(port)) if parts.next().is_none() => {
            (TransportKind::Tcp, port)
        }
        Some(libp2p::multiaddr::Protocol::Udp(port))
            if parts.next() == Some(libp2p::multiaddr::Protocol::QuicV1)
                && parts.next().is_none() =>
        {
            (TransportKind::Quic, port)
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    if port == 0
        || ip.is_multicast()
        || matches!(ip, std::net::IpAddr::V4(address) if address.is_broadcast())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if matches!(ip, std::net::IpAddr::V6(address) if address.is_unicast_link_local()) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((kind, SocketAddr::new(ip, port)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_limits_reject_unbounded_or_inconsistent_values() {
        let mut limits = RelayServerLimits::default();
        assert!(limits.validate().is_ok());

        limits.max_circuits = 0;
        assert!(limits.validate().is_err());

        limits = RelayServerLimits::default();
        limits.max_circuits_per_peer = limits.max_circuits + 1;
        assert!(limits.validate().is_err());

        limits = RelayServerLimits::default();
        limits.max_circuit_duration = Duration::from_secs(u32::MAX as u64 + 1);
        assert!(limits.validate().is_err());

        limits = RelayServerLimits::default();
        limits.reservation_duration = Duration::from_secs(u32::MAX as u64 + 1);
        assert!(limits.validate().is_err());

        limits = RelayServerLimits::default();
        limits.max_circuit_bytes = 0;
        assert!(limits.validate().is_err());
    }

    #[test]
    fn relay_server_identity_is_the_routing_peer_id() {
        let key = Keypair::generate_ed25519();
        let expected = key.public().to_peer_id();
        let server = RelayServer::new(key, RelayServerLimits::default()).unwrap();
        assert_eq!(server.peer_id(), expected);
        assert_eq!(
            server.swarm.behaviour().dht.mode(),
            libp2p::kad::Mode::Server
        );
    }

    #[test]
    fn bootstrap_server_routes_public_addresses_from_identified_dht_peers() {
        let key = Keypair::generate_ed25519();
        let mut server = RelayServer::new(key, RelayServerLimits::default()).unwrap();
        let remote = Keypair::generate_ed25519();
        let peer_id = remote.public().to_peer_id();
        let accepted: Multiaddr = format!("/ip4/8.8.8.8/tcp/4001/p2p/{peer_id}")
            .parse()
            .unwrap();
        let private: Multiaddr = format!("/ip4/192.168.1.5/tcp/4001/p2p/{peer_id}")
            .parse()
            .unwrap();

        server.add_identified_peer(
            peer_id,
            identify::Info {
                public_key: remote.public(),
                protocol_version: "/asl/identify/1.0.0".into(),
                agent_version: "asl-test".into(),
                listen_addrs: vec![accepted.clone(), private],
                protocols: vec![libp2p::StreamProtocol::new("/asl/kad/1.0.0")],
                observed_addr: "/ip4/8.8.4.4/tcp/4001".parse().unwrap(),
                signed_peer_record: None,
            },
        );

        let matching = server
            .swarm
            .behaviour_mut()
            .dht
            .kbuckets()
            .flat_map(|bucket| {
                bucket
                    .iter()
                    .filter(|entry| entry.node.key.preimage() == &peer_id)
                    .flat_map(|entry| entry.node.value.iter().cloned().collect::<Vec<_>>())
                    .collect::<Vec<_>>()
            })
            .collect::<Vec<_>>();
        assert_eq!(matching, vec![accepted]);
    }

    #[test]
    fn relay_blob_service_stores_and_returns_opaque_chunks() {
        let key = Keypair::generate_ed25519();
        let mut server = RelayServer::new(key, RelayServerLimits::default()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        server
            .enable_blob_store(directory.path(), 1024 * 1024, Duration::from_secs(60 * 60))
            .unwrap();
        let now = std::time::SystemTime::now();
        let expires = now + Duration::from_secs(30 * 60);
        let now_ms = now
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let expires_at_ms = expires
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ciphertext = vec![0xa5; 32 * 1024];

        let stored = server.handle_blob_request(BlobRequest {
            operation: BlobOperation::Store,
            request_id: asl_types::ids::Id128([1; 16]),
            blob_id: [2; 32],
            chunk_index: 4,
            expires_at_ms,
            payload: ciphertext.clone(),
        });
        assert_eq!(stored.status, BlobStatus::Stored);

        let fetched = server.handle_blob_request(BlobRequest {
            operation: BlobOperation::Fetch,
            request_id: asl_types::ids::Id128([3; 16]),
            blob_id: [2; 32],
            chunk_index: 4,
            expires_at_ms: 0,
            payload: Vec::new(),
        });
        assert_eq!(fetched.status, BlobStatus::Data);
        assert_eq!(fetched.payload, ciphertext);
        assert!(expires_at_ms > now_ms);
    }

    #[tokio::test]
    async fn relay_server_binds_a_tcp_listener() {
        let key = Keypair::generate_ed25519();
        let mut server = RelayServer::new(key, RelayServerLimits::default()).unwrap();
        server
            .listen(
                TransportKind::Tcp,
                SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 0),
            )
            .unwrap();

        let event = tokio::time::timeout(Duration::from_secs(5), server.swarm.select_next_some())
            .await
            .unwrap();
        let SwarmEvent::NewListenAddr { address, .. } = event else {
            panic!("expected relay listener address, got {event:?}");
        };
        assert!(address.iter().any(|protocol| {
            matches!(protocol, libp2p::multiaddr::Protocol::Tcp(port) if port != 0)
        }));
    }

    #[tokio::test]
    async fn relay_peer_serves_persisted_encrypted_blob_chunks() {
        use crate::transport::{LocalTransport, TransportEvent};
        use std::time::{SystemTime, UNIX_EPOCH};

        let relay_key = Keypair::generate_ed25519();
        let relay_peer = relay_key.public().to_peer_id();
        let mut server = RelayServer::new(relay_key, RelayServerLimits::default()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        server
            .enable_blob_store(directory.path(), 1024 * 1024, Duration::from_secs(60 * 60))
            .unwrap();
        server
            .listen(
                TransportKind::Tcp,
                SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 0),
            )
            .unwrap();
        let listener_address = tokio::time::timeout(Duration::from_secs(5), server.next_event())
            .await
            .unwrap()
            .unwrap()
            .with(libp2p::multiaddr::Protocol::P2p(relay_peer));
        let relay_task = tokio::spawn(server.run());

        let mut client = LocalTransport::new(Keypair::generate_ed25519()).unwrap();
        client.set_address_policy(AddressPolicy::RelayOnly).unwrap();
        let endpoint = parse_relay_endpoint(&listener_address).unwrap();
        client.reserve_relay(&listener_address).unwrap();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if matches!(
                    client.next_event().await.unwrap(),
                    TransportEvent::RelayReserved { relay_peer_id, .. } if relay_peer_id == relay_peer
                ) {
                    break;
                }
            }
        })
        .await
        .unwrap();

        let now = SystemTime::now();
        let expires_at_ms = now
            .checked_add(Duration::from_secs(300))
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let ciphertext = vec![0xb7; 16_384];
        client
            .request_blob(
                &endpoint,
                BlobRequest {
                    operation: BlobOperation::Store,
                    request_id: asl_types::ids::Id128([1; 16]),
                    blob_id: [2; 32],
                    chunk_index: 7,
                    expires_at_ms,
                    payload: ciphertext.clone(),
                },
            )
            .unwrap();
        let stored = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let TransportEvent::BlobResponse { response, .. } =
                    client.next_event().await.unwrap()
                {
                    break response;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(stored.status, BlobStatus::Stored);

        client
            .request_blob(
                &endpoint,
                BlobRequest {
                    operation: BlobOperation::Fetch,
                    request_id: asl_types::ids::Id128([3; 16]),
                    blob_id: [2; 32],
                    chunk_index: 7,
                    expires_at_ms: 0,
                    payload: Vec::new(),
                },
            )
            .unwrap();
        let fetched = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let TransportEvent::BlobResponse { response, .. } =
                    client.next_event().await.unwrap()
                {
                    break response;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(fetched.status, BlobStatus::Data);
        assert_eq!(fetched.payload, ciphertext);

        relay_task.abort();
    }

    #[tokio::test]
    async fn idle_blob_store_reclaims_expired_chunks_without_client_traffic() {
        let key = Keypair::generate_ed25519();
        let mut server = RelayServer::new(key, RelayServerLimits::default()).unwrap();
        let directory = tempfile::tempdir().unwrap();
        server
            .enable_blob_store(directory.path(), 1024, Duration::from_millis(50))
            .unwrap();
        let blob_id = [0xa5; 32];
        let expires_at_ms = std::time::SystemTime::now()
            .checked_add(Duration::from_secs(60))
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let response = server.handle_blob_request(BlobRequest {
            operation: BlobOperation::Store,
            request_id: asl_types::ids::Id128([5; 16]),
            blob_id,
            chunk_index: 0,
            expires_at_ms,
            payload: b"ciphertext".to_vec(),
        });
        assert_eq!(response.status, BlobStatus::Stored);

        server
            .listen(
                TransportKind::Tcp,
                SocketAddr::new(std::net::Ipv4Addr::LOCALHOST.into(), 0),
            )
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), server.next_event())
            .await
            .unwrap()
            .unwrap();
        let relay_task = tokio::spawn(server.run());

        tokio::time::sleep(Duration::from_millis(200)).await;

        let blob_directory = directory.path().join("a5".repeat(32));
        let remaining = std::fs::read_dir(blob_directory)
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
            .count();
        assert_eq!(remaining, 0);
        relay_task.abort();
    }

    #[test]
    fn relay_multiaddr_places_circuit_after_transport_and_peer() {
        let relay_peer_id = Keypair::generate_ed25519().public().to_peer_id();
        let target_peer_id = Keypair::generate_ed25519().public().to_peer_id();
        let address = relay_multiaddr(
            &relay_peer_id,
            &target_peer_id,
            SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 4_001)),
            TransportKind::Tcp,
        )
        .unwrap();
        assert_eq!(
            address.to_string(),
            format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer_id}/p2p-circuit/p2p/{target_peer_id}")
        );
    }

    #[test]
    fn relay_endpoint_and_route_parsers_require_exact_peer_bound_ip_paths() {
        let relay_peer_id = Keypair::generate_ed25519().public().to_peer_id();
        let target_peer_id = Keypair::generate_ed25519().public().to_peer_id();
        let endpoint: Multiaddr = format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer_id}")
            .parse()
            .unwrap();
        let parsed = parse_relay_endpoint(&endpoint).unwrap();
        assert_eq!(parsed.peer_id, relay_peer_id);
        assert_eq!(parsed.transport, TransportKind::Tcp);
        assert_eq!(parsed.socket, SocketAddr::from(([127, 0, 0, 1], 4_001)));

        let route = relay_route_address(&endpoint, &target_peer_id).unwrap();
        let parsed_route = parse_relay_route(&route).unwrap();
        assert_eq!(parsed_route.endpoint, parsed);
        assert_eq!(parsed_route.target_peer_id, Some(target_peer_id));

        for invalid in [
            format!("/dns4/relay.example/tcp/4001/p2p/{relay_peer_id}"),
            format!("/ip4/127.0.0.1/tcp/4001/p2p/{relay_peer_id}/ws"),
            format!("/ip4/127.0.0.1/udp/4001/quic-v1/p2p/{relay_peer_id}/p2p-circuit"),
            format!("/ip6/fe80::1/tcp/4001/p2p/{relay_peer_id}"),
        ] {
            let address: Multiaddr = invalid.parse().unwrap();
            assert!(parse_relay_endpoint(&address).is_err(), "{address}");
        }
    }

    #[test]
    fn relay_listener_parser_accepts_only_tcp_or_quic_ip_endpoints() {
        assert_eq!(
            parse_relay_listen_multiaddr("/ip4/0.0.0.0/tcp/4001").unwrap(),
            (
                TransportKind::Tcp,
                SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 4_001)
            )
        );
        assert_eq!(
            parse_relay_listen_multiaddr("/ip6/::/udp/4001/quic-v1").unwrap(),
            (
                TransportKind::Quic,
                SocketAddr::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 4_001)
            )
        );
        for invalid in [
            "/dns4/relay.example/tcp/4001",
            "/ip4/0.0.0.0/tcp/4001/ws",
            "/ip4/0.0.0.0/tcp/0",
            "/ip6/fe80::1/tcp/4001",
            "/ip4/224.0.0.1/tcp/4001",
            "/ip4/255.255.255.255/tcp/4001",
        ] {
            assert!(parse_relay_listen_multiaddr(invalid).is_err(), "{invalid}");
        }
    }
}
