#![allow(unreachable_code)]

use super::*;
use crate::address_policy::{AddressPolicy, validate_multiaddr};
use crate::codec::{BLOB_PROTOCOL, BlobCodec, BlobRequest, BlobResponse};
use crate::dht::BoundedRecordStore;
use libp2p::{
    autonat, dcutr, gossipsub, identify, kad, mdns, relay,
    request_response::ProtocolSupport,
    swarm::{THandlerInEvent, behaviour::toggle::Toggle, dummy},
};
use std::{
    convert::Infallible,
    task::{Context, Poll},
};

#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "BehaviourEvent")]
pub(super) struct AslBehaviour {
    admission: Admission,
    discovery: DiscoveryBehaviour,
    relay: relay::client::Behaviour,
    relay_server: relay::Behaviour,
    identify: identify::Behaviour,
    pub(super) dht: kad::Behaviour<BoundedRecordStore>,
    pub(super) control: request_response::Behaviour<ControlCodec>,
    pub(super) identity_proof: request_response::Behaviour<IdentityProofCodec>,
    pub(super) pairing: request_response::Behaviour<PairingCodec>,
    pub(super) bulk: request_response::Behaviour<BulkCodec>,
    pub(super) blob: request_response::Behaviour<BlobCodec>,
    pub(super) group: Toggle<request_response::Behaviour<GroupStreamCodec>>,
    pub(super) gossip: super::gossip::GossipBehaviour,
    pub(super) autonat: autonat::Behaviour,
    pub(super) dcutr: dcutr::Behaviour,
}

#[derive(Debug)]
pub(super) enum BehaviourEvent {
    #[allow(dead_code)]
    Admission(Infallible),
    Discovery(DiscoveryEvent),
    Relay(relay::client::Event),
    RelayServer(relay::Event),
    Identify(Box<identify::Event>),
    Kad(kad::Event),
    Control(request_response::Event<WireFrame, WireFrame>),
    IdentityProof(request_response::Event<IdentityProofRequest, IdentityProof>),
    Pairing(request_response::Event<PairingInvite, PairingExchange>),
    Bulk(request_response::Event<BulkRequest, BulkResponse>),
    Blob(request_response::Event<BlobRequest, BlobResponse>),
    Group(request_response::Event<TimedGroupEnvelope, GroupEnvelope>),
    Gossip(gossipsub::Event),
    Autonat(autonat::Event),
    Dcutr(dcutr::Event),
}

#[derive(Debug)]
pub(super) enum DiscoveryEvent {
    Mdns(mdns::Event),
}

impl From<Infallible> for BehaviourEvent {
    fn from(value: Infallible) -> Self {
        match value {}
    }
}

impl From<DiscoveryEvent> for BehaviourEvent {
    fn from(value: DiscoveryEvent) -> Self {
        Self::Discovery(value)
    }
}

impl From<relay::client::Event> for BehaviourEvent {
    fn from(value: relay::client::Event) -> Self {
        Self::Relay(value)
    }
}

impl From<relay::Event> for BehaviourEvent {
    fn from(value: relay::Event) -> Self {
        Self::RelayServer(value)
    }
}

impl From<identify::Event> for BehaviourEvent {
    fn from(value: identify::Event) -> Self {
        Self::Identify(Box::new(value))
    }
}

impl From<kad::Event> for BehaviourEvent {
    fn from(value: kad::Event) -> Self {
        Self::Kad(value)
    }
}

impl From<request_response::Event<WireFrame, WireFrame>> for BehaviourEvent {
    fn from(value: request_response::Event<WireFrame, WireFrame>) -> Self {
        Self::Control(value)
    }
}

impl From<request_response::Event<IdentityProofRequest, IdentityProof>> for BehaviourEvent {
    fn from(value: request_response::Event<IdentityProofRequest, IdentityProof>) -> Self {
        Self::IdentityProof(value)
    }
}

impl From<request_response::Event<PairingInvite, PairingExchange>> for BehaviourEvent {
    fn from(value: request_response::Event<PairingInvite, PairingExchange>) -> Self {
        Self::Pairing(value)
    }
}

impl From<request_response::Event<BulkRequest, BulkResponse>> for BehaviourEvent {
    fn from(value: request_response::Event<BulkRequest, BulkResponse>) -> Self {
        Self::Bulk(value)
    }
}

impl From<request_response::Event<BlobRequest, BlobResponse>> for BehaviourEvent {
    fn from(value: request_response::Event<BlobRequest, BlobResponse>) -> Self {
        Self::Blob(value)
    }
}

impl From<request_response::Event<TimedGroupEnvelope, GroupEnvelope>> for BehaviourEvent {
    fn from(value: request_response::Event<TimedGroupEnvelope, GroupEnvelope>) -> Self {
        Self::Group(value)
    }
}

impl From<gossipsub::Event> for BehaviourEvent {
    fn from(value: gossipsub::Event) -> Self {
        Self::Gossip(value)
    }
}

impl From<autonat::Event> for BehaviourEvent {
    fn from(value: autonat::Event) -> Self {
        Self::Autonat(value)
    }
}

impl From<dcutr::Event> for BehaviourEvent {
    fn from(value: dcutr::Event) -> Self {
        Self::Dcutr(value)
    }
}

impl AslBehaviour {
    pub(super) fn new(
        local_peer_id: libp2p::PeerId,
        local_public_key: libp2p::identity::PublicKey,
        relay: relay::client::Behaviour,
        loopback_groups: bool,
        traversal: TraversalConfig,
    ) -> Self {
        fn request_response<C: request_response::Codec + Clone + Send + 'static>(
            codec: C,
            protocol: C::Protocol,
        ) -> request_response::Behaviour<C> {
            request_response_with_timeout(codec, protocol, REQUEST_TIMEOUT)
        }

        fn request_response_with_timeout<C: request_response::Codec + Clone + Send + 'static>(
            codec: C,
            protocol: C::Protocol,
            timeout: Duration,
        ) -> request_response::Behaviour<C> {
            request_response::Behaviour::with_codec(
                codec,
                [(protocol, ProtocolSupport::Full)],
                request_response::Config::default()
                    .with_request_timeout(timeout)
                    .with_max_concurrent_streams(MAX_PROTOCOL_STREAMS_PER_PEER),
            )
        }

        let store = BoundedRecordStore::new(local_peer_id);
        let mut kad_config = kad::Config::new(libp2p::StreamProtocol::new("/asl/kad/1.0.0"));
        kad_config
            .set_query_timeout(super::DHT_QUERY_TIMEOUT)
            .set_record_filtering(kad::StoreInserts::FilterBoth)
            .set_record_ttl(Some(Duration::from_secs(30 * 60)))
            .set_publication_interval(Some(Duration::from_secs(10 * 60)))
            .set_provider_record_ttl(Some(Duration::from_secs(60 * 60)))
            .set_provider_publication_interval(Some(Duration::from_secs(15 * 60)));
        let mut dht = kad::Behaviour::with_config(local_peer_id, store, kad_config);
        dht.set_mode(None);

        let autonat_config = autonat::Config {
            timeout: traversal.autonat_request_timeout(),
            boot_delay: traversal.autonat_boot_delay(),
            refresh_interval: traversal.autonat_refresh_interval(),
            retry_interval: traversal.autonat_retry_interval(),
            throttle_server_period: traversal.autonat_retry_interval(),
            confidence_max: usize::from(traversal.autonat_confidence_max),
            max_peer_addresses: usize::from(traversal.autonat_max_peer_addresses),
            ..autonat::Config::default()
        };
        let identify_config =
            identify::Config::new("/asl/identify/1.0.0".to_owned(), local_public_key)
                .with_agent_version(format!("asl/{}", env!("CARGO_PKG_VERSION")))
                .with_interval(traversal.identify_interval())
                .with_push_listen_addr_updates(true);
        let relay_server_config = relay::Config {
            max_reservations: 256,
            max_circuits: 64,
            max_circuit_duration: Duration::from_secs(30 * 60),
            max_circuit_bytes: 256 * 1024 * 1024,
            ..relay::Config::default()
        };

        Self {
            admission: Admission::new(
                local_peer_id,
                AddressPolicy::LoopbackOnly,
                usize::from(
                    traversal
                        .autonat_max_peer_addresses
                        .max(traversal.max_relay_routes_per_dial),
                ),
            ),
            discovery: DiscoveryBehaviour::new(local_peer_id),
            relay,
            relay_server: relay::Behaviour::new(local_peer_id, relay_server_config),
            identify: identify::Behaviour::new(identify_config),
            dht,
            control: request_response(ControlCodec, CONTROL_PROTOCOL),
            identity_proof: request_response(IdentityProofCodec, IDENTITY_PROOF_PROTOCOL),
            pairing: request_response_with_timeout(
                PairingCodec,
                PAIRING_PROTOCOL,
                PAIRING_REQUEST_TIMEOUT,
            ),
            bulk: request_response(BulkCodec, BULK_PROTOCOL),
            blob: request_response(BlobCodec, BLOB_PROTOCOL),
            group: loopback_groups
                .then(|| request_response(GroupStreamCodec::new(REQUEST_TIMEOUT), GROUP_PROTOCOL))
                .into(),
            gossip: super::gossip::new_behaviour()
                .expect("static bounded gossipsub configuration must be valid"),
            autonat: autonat::Behaviour::new(local_peer_id, autonat_config),
            dcutr: dcutr::Behaviour::new(local_peer_id),
        }
    }

    pub(super) fn set_address_policy(&mut self, policy: AddressPolicy) -> io::Result<()> {
        self.discovery.set_address_policy(policy)?;
        self.admission.policy = policy;
        Ok(())
    }

    pub(super) fn set_peer_blocked(
        &mut self,
        peer: libp2p::PeerId,
        blocked: bool,
    ) -> io::Result<()> {
        self.admission.set_peer_blocked(peer, blocked)
    }

    pub(super) fn allow_relay_endpoint(
        &mut self,
        endpoint: crate::relay::RelayEndpoint,
    ) -> io::Result<()> {
        self.admission.allow_relay_endpoint(endpoint.clone())?;
        self.autonat
            .add_server(endpoint.peer_id, Some(endpoint.address.clone()));
        Ok(())
    }
}

pub(super) struct DiscoveryBehaviour {
    local_peer_id: libp2p::PeerId,
    policy: AddressPolicy,
    mdns: Option<mdns::tokio::Behaviour>,
}

impl DiscoveryBehaviour {
    fn new(local_peer_id: libp2p::PeerId) -> Self {
        Self {
            local_peer_id,
            policy: AddressPolicy::LoopbackOnly,
            mdns: None,
        }
    }

    fn set_address_policy(&mut self, policy: AddressPolicy) -> io::Result<()> {
        if self.mdns.is_some() && !policy.includes_lan() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if policy.includes_lan() && self.mdns.is_none() {
            self.mdns = Some(
                mdns::tokio::Behaviour::new(
                    mdns::Config {
                        query_interval: Duration::from_secs(15),
                        enable_ipv6: true,
                        ..mdns::Config::default()
                    },
                    self.local_peer_id,
                )
                .map_err(io::Error::other)?,
            );
        }
        self.policy = policy;
        Ok(())
    }
}

impl NetworkBehaviour for DiscoveryBehaviour {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = DiscoveryEvent;

    fn handle_pending_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<(), ConnectionDenied> {
        Ok(())
    }

    fn handle_pending_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: Option<libp2p::PeerId>,
        _: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        Ok(Vec::new())
    }

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: libp2p::PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<Self::ConnectionHandler, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: libp2p::PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<Self::ConnectionHandler, ConnectionDenied> {
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, event: FromSwarm<'_>) {
        if let Some(mdns) = &mut self.mdns {
            mdns.on_swarm_event(event);
        }
    }

    fn on_connection_handler_event(
        &mut self,
        _: libp2p::PeerId,
        _: ConnectionId,
        event: Infallible,
    ) {
        match event {}
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        let Some(mdns) = &mut self.mdns else {
            return Poll::Pending;
        };

        loop {
            match mdns.poll(cx) {
                Poll::Ready(ToSwarm::NewExternalAddrOfPeer { peer_id, address }) => {
                    if validate_multiaddr(self.policy, &peer_id, &address).is_ok() {
                        return Poll::Ready(ToSwarm::NewExternalAddrOfPeer { peer_id, address });
                    }
                }
                Poll::Ready(event) => {
                    return Poll::Ready(event.map_out(DiscoveryEvent::Mdns));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}
