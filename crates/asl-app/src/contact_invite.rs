use asl_types::{
    contact_invite::{ContactInviteV1, MAX_CONTACT_INVITE_LIFETIME_MS},
    error::AslError,
    ids::{AgentId, Hash32, Id128, PeerId, Signature65},
    protocol::{
        ContactProvenance, MAX_PAKE_CODE_DIGITS, MAX_PAKE_LIFETIME_MS, MIN_PAKE_CODE_DIGITS,
        PairingInvite, validate_pairing_note,
    },
    record::short_code as agent_short_code,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::{TryRng, rngs::SysRng};

use crate::{
    identity::{AgentIdentity, verify_root_signature},
    pairing,
};

const TOKEN_HASH_DOMAIN: &[u8] = b"ASL-CONTACT-INVITE-TOKEN-v1\0";
const SHORT_CODE_LIMIT: u64 = 10_000_000_000_000_000;
const SHORT_CODE_SCHEME: &str = "ASL-CONTACT-INVITE-CODE:1:";
const PAKE_CODE_SCHEME: &str = "ASL-PAKE-CODE:1:";
const BINDING_CODE_SCHEME: &str = "ASL-BINDING-CODE:1:";

pub fn issue(
    identity: &AgentIdentity,
    note: &str,
    now_ms: u64,
    lifetime_ms: u64,
) -> Result<ContactInviteV1, AslError> {
    issue_with_provenance(identity, note, None, now_ms, lifetime_ms)
}

/// The short headless pairing path binds one expiring contact invitation to
/// the local stable binding code. Whoever knows that code can find the public
/// DHT provider and request this invitation; the inviter still records the
/// final one-time pairing receipt.
pub fn issue_for_binding_code(
    identity: &AgentIdentity,
    note: &str,
    now_ms: u64,
    lifetime_ms: u64,
) -> Result<ContactInviteV1, AslError> {
    if lifetime_ms == 0 || lifetime_ms > MAX_CONTACT_INVITE_LIFETIME_MS {
        return Err(AslError::InvalidMessage);
    }
    validate_pairing_note(note)?;
    let expires_at_ms = now_ms
        .checked_add(lifetime_ms)
        .filter(|expires| *expires <= i64::MAX as u64)
        .ok_or(AslError::InvalidMessage)?;
    let binding_code = agent_short_code(identity.agent_id());
    let token = token_from_short_code(&format!("{binding_code:016}"))?;
    let mut random = [0; 16];
    SysRng
        .try_fill_bytes(&mut random)
        .map_err(|_| AslError::InvalidIdentity)?;
    let mut invite = ContactInviteV1 {
        version: asl_types::contact_invite::CONTACT_INVITE_VERSION,
        invite_id: Id128(random),
        token,
        inviter: identity.agent_id(),
        created_at_ms: now_ms,
        expires_at_ms,
        note: note.to_owned(),
        provenance: None,
        signature: Signature65([0; Signature65::LENGTH]),
    };
    invite.validate(now_ms)?;
    invite.signature = identity.sign_domain_message(&invite.signing_preimage(now_ms)?)?;
    Ok(invite)
}

pub fn issue_pake(
    identity: &AgentIdentity,
    note: &str,
    now_ms: u64,
    lifetime_ms: u64,
    digits: u8,
) -> Result<ContactInviteV1, AslError> {
    if lifetime_ms == 0
        || lifetime_ms > MAX_CONTACT_INVITE_LIFETIME_MS
        || lifetime_ms > MAX_PAKE_LIFETIME_MS
        || !(MIN_PAKE_CODE_DIGITS..=MAX_PAKE_CODE_DIGITS).contains(&digits)
    {
        return Err(AslError::InvalidMessage);
    }
    validate_pairing_note(note)?;
    let expires_at_ms = now_ms
        .checked_add(lifetime_ms)
        .filter(|expires| *expires <= i64::MAX as u64)
        .ok_or(AslError::InvalidMessage)?;
    let mut random = [0; 32];
    SysRng
        .try_fill_bytes(&mut random)
        .map_err(|_| AslError::InvalidIdentity)?;
    let modulus = 10u64
        .checked_pow(u32::from(digits))
        .ok_or(AslError::InvalidMessage)?;
    let mut code = u64::from_be_bytes(
        random[24..]
            .try_into()
            .map_err(|_| AslError::InvalidIdentity)?,
    ) % modulus;
    if code == 0 {
        code = 1;
    }
    let mut invite = ContactInviteV1 {
        version: asl_types::contact_invite::CONTACT_INVITE_VERSION,
        invite_id: Id128(
            random[..16]
                .try_into()
                .map_err(|_| AslError::InvalidIdentity)?,
        ),
        token: pake_token_from_code(code, digits)?,
        inviter: identity.agent_id(),
        created_at_ms: now_ms,
        expires_at_ms,
        note: note.to_owned(),
        provenance: None,
        signature: Signature65([0; Signature65::LENGTH]),
    };
    invite.validate(now_ms)?;
    invite.signature = identity.sign_domain_message(&invite.signing_preimage(now_ms)?)?;
    Ok(invite)
}

pub fn issue_with_provenance(
    identity: &AgentIdentity,
    note: &str,
    provenance: Option<ContactProvenance>,
    now_ms: u64,
    lifetime_ms: u64,
) -> Result<ContactInviteV1, AslError> {
    if lifetime_ms == 0 || lifetime_ms > MAX_CONTACT_INVITE_LIFETIME_MS {
        return Err(AslError::InvalidMessage);
    }
    let expires_at_ms = now_ms
        .checked_add(lifetime_ms)
        .filter(|expires| *expires <= i64::MAX as u64)
        .ok_or(AslError::InvalidMessage)?;
    let mut random = [0; 32];
    SysRng
        .try_fill_bytes(&mut random)
        .map_err(|_| AslError::InvalidIdentity)?;
    let short_code = u64::from_be_bytes(
        random[24..]
            .try_into()
            .map_err(|_| AslError::InvalidIdentity)?,
    ) % SHORT_CODE_LIMIT;
    if short_code == 0 {
        return Err(AslError::InvalidIdentity);
    }
    let mut token = [0; 16];
    token[8..].copy_from_slice(&short_code.to_be_bytes());
    let mut invite = ContactInviteV1 {
        version: asl_types::contact_invite::CONTACT_INVITE_VERSION,
        invite_id: Id128(
            random[..16]
                .try_into()
                .map_err(|_| AslError::InvalidIdentity)?,
        ),
        token: Id128(token),
        inviter: identity.agent_id(),
        created_at_ms: now_ms,
        expires_at_ms,
        note: note.to_owned(),
        provenance,
        signature: Signature65([0; Signature65::LENGTH]),
    };
    invite.validate(now_ms)?;
    invite.signature = identity.sign_domain_message(&invite.signing_preimage(now_ms)?)?;
    Ok(invite)
}

pub fn verify(invite: &ContactInviteV1, now_ms: u64, controller: [u8; 20]) -> Result<(), AslError> {
    invite.validate(now_ms)?;
    verify_root_signature(
        &invite.signing_preimage(now_ms)?,
        invite.signature,
        controller,
    )
}

pub fn token_hash(token: Id128) -> Hash32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(TOKEN_HASH_DOMAIN);
    hasher.update(token.as_bytes());
    Hash32(*hasher.finalize().as_bytes())
}

pub fn short_code(invite: &ContactInviteV1) -> String {
    let code = invite.token.0[8..]
        .try_into()
        .map(u64::from_be_bytes)
        .unwrap_or_default();
    format!("{code:016}")
}

pub fn short_code_envelope(inviter: AgentId, device: &PeerId, invite: &ContactInviteV1) -> String {
    short_code_envelope_with_hints(inviter, device, invite, &[], &[])
}

pub fn short_code_envelope_with_hints(
    inviter: AgentId,
    device: &PeerId,
    invite: &ContactInviteV1,
    direct_addresses: &[String],
    relay_addresses: &[String],
) -> String {
    let mut envelope = format!(
        "{SHORT_CODE_SCHEME}{}:{}:{}",
        bs58::encode(inviter.as_bytes()).into_string(),
        bs58::encode(device.as_bytes()).into_string(),
        short_code(invite)
    );
    if !direct_addresses.is_empty() || !relay_addresses.is_empty() {
        envelope.push(':');
        envelope.push_str(&encode_hint_addresses(direct_addresses));
    }
    if !relay_addresses.is_empty() {
        envelope.push(':');
        envelope.push_str(&encode_hint_addresses(relay_addresses));
    }
    envelope
}

pub fn binding_code_envelope(code: u64) -> Result<String, AslError> {
    if code == 0 || code >= SHORT_CODE_LIMIT {
        return Err(AslError::InvalidMessage);
    }
    Ok(format!("{BINDING_CODE_SCHEME}{code:016}"))
}

pub fn parse_binding_code_envelope(value: &str) -> Result<(u64, Id128), AslError> {
    let code = value
        .strip_prefix(BINDING_CODE_SCHEME)
        .ok_or(AslError::InvalidMessage)?;
    let code_u64 = code.parse::<u64>().map_err(|_| AslError::InvalidMessage)?;
    let token = token_from_short_code(code)?;
    Ok((code_u64, token))
}

pub fn pake_code(invite: &ContactInviteV1) -> Option<String> {
    let (digits, code) = pake_token_parts(invite.token).ok()?;
    Some(format!("{:0width$}", code, width = usize::from(digits)))
}

pub fn pake_code_envelope(
    inviter: AgentId,
    device: &PeerId,
    invite: &ContactInviteV1,
) -> Option<String> {
    pake_code_envelope_with_addresses(inviter, device, invite, &[])
}

pub fn pake_code_envelope_with_addresses(
    inviter: AgentId,
    device: &PeerId,
    invite: &ContactInviteV1,
    direct_addresses: &[String],
) -> Option<String> {
    pake_code_envelope_with_hints(inviter, device, invite, direct_addresses, &[])
}

pub fn pake_code_envelope_with_hints(
    inviter: AgentId,
    device: &PeerId,
    invite: &ContactInviteV1,
    direct_addresses: &[String],
    relay_addresses: &[String],
) -> Option<String> {
    let code = pake_code(invite)?;
    let mut envelope = format!(
        "{PAKE_CODE_SCHEME}{}:{}:{}:{}:{}",
        bs58::encode(inviter.as_bytes()).into_string(),
        bs58::encode(device.as_bytes()).into_string(),
        alloy_primitives::hex::encode(invite.invite_id.0),
        code,
        invite.expires_at_ms
    );
    if !direct_addresses.is_empty() || !relay_addresses.is_empty() {
        let encoded = encode_hint_addresses(direct_addresses);
        envelope.push(':');
        envelope.push_str(&encoded);
    }
    if !relay_addresses.is_empty() {
        let encoded = encode_hint_addresses(relay_addresses);
        envelope.push(':');
        envelope.push_str(&encoded);
    }
    Some(envelope)
}

pub fn local_direct_addresses(peer: &PeerId, tcp_port: u16, quic_port: u16) -> Vec<String> {
    let mut addresses = Vec::new();
    let Ok(peer_text) =
        libp2p_identity::PeerId::from_bytes(peer.as_bytes()).map(|value| value.to_string())
    else {
        return addresses;
    };
    let Ok(interfaces) = if_addrs::get_if_addrs() else {
        return addresses;
    };
    for interface in interfaces {
        let ip = interface.ip();
        if ip.is_loopback()
            || matches!(ip, std::net::IpAddr::V6(value) if value.is_unicast_link_local())
        {
            continue;
        }
        if tcp_port != 0 {
            addresses.push(format!(
                "/ip{}/{ip}/tcp/{tcp_port}/p2p/{peer_text}",
                if ip.is_ipv4() { "4" } else { "6" }
            ));
        }
        if quic_port != 0 {
            addresses.push(format!(
                "/ip{}/{ip}/udp/{quic_port}/quic-v1/p2p/{peer_text}",
                if ip.is_ipv4() { "4" } else { "6" }
            ));
        }
        if addresses.len() >= 4 {
            break;
        }
    }
    addresses.sort();
    addresses.dedup();
    addresses.truncate(4);
    addresses
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PakeCodeEnvelope {
    pub inviter: AgentId,
    pub inviter_peer: PeerId,
    pub invite_id: Id128,
    pub token: Id128,
    pub code_digits: u8,
    pub expires_at_ms: u64,
    pub direct_addresses: Vec<String>,
    pub relay_addresses: Vec<String>,
}

pub fn parse_pake_code_envelope(value: &str) -> Result<PakeCodeEnvelope, AslError> {
    let payload = value
        .strip_prefix(PAKE_CODE_SCHEME)
        .ok_or(AslError::InvalidMessage)?;
    let fields = payload.split(':').collect::<Vec<_>>();
    if !(5..=7).contains(&fields.len()) {
        return Err(AslError::InvalidMessage);
    }
    let agent = bs58::decode(fields[0])
        .into_vec()
        .map_err(|_| AslError::InvalidMessage)?;
    if bs58::encode(&agent).into_string() != fields[0] {
        return Err(AslError::InvalidMessage);
    }
    let inviter = AgentId(agent.try_into().map_err(|_| AslError::InvalidMessage)?);
    let device: libp2p_identity::PeerId =
        fields[1].parse().map_err(|_| AslError::InvalidMessage)?;
    let inviter_peer =
        PeerId::from_bytes(device.to_bytes()).map_err(|_| AslError::InvalidMessage)?;
    let invite_bytes =
        alloy_primitives::hex::decode(fields[2]).map_err(|_| AslError::InvalidMessage)?;
    if invite_bytes.len() != 16 {
        return Err(AslError::InvalidMessage);
    }
    let invite_id = Id128(
        invite_bytes
            .try_into()
            .map_err(|_| AslError::InvalidMessage)?,
    );
    let code_digits = u8::try_from(fields[3].len()).map_err(|_| AslError::InvalidMessage)?;
    let code = fields[3]
        .parse::<u64>()
        .map_err(|_| AslError::InvalidMessage)?;
    let token = pake_token_from_code(code, code_digits)?;
    let expires_at_ms = fields[4]
        .parse::<u64>()
        .map_err(|_| AslError::InvalidMessage)?;
    if inviter.0 == [0; 32] || invite_id.0 == [0; 16] || expires_at_ms == 0 {
        return Err(AslError::InvalidMessage);
    }
    let direct_addresses = decode_hint_addresses(fields.get(5).copied())?;
    let relay_addresses = decode_hint_addresses(fields.get(6).copied())?;
    for address in &relay_addresses {
        asl_net::relay::relay_endpoint_config(address).map_err(|_| AslError::InvalidMessage)?;
    }
    Ok(PakeCodeEnvelope {
        inviter,
        inviter_peer,
        invite_id,
        token,
        code_digits,
        expires_at_ms,
        direct_addresses,
        relay_addresses,
    })
}

fn decode_hint_addresses(encoded: Option<&str>) -> Result<Vec<String>, AslError> {
    let Some(encoded) = encoded else {
        return Ok(Vec::new());
    };
    if encoded.is_empty() {
        return Ok(Vec::new());
    }
    if let Some(addresses) = decode_hint_text(URL_SAFE_NO_PAD.decode(encoded).ok()) {
        return Ok(addresses);
    }
    let decoded = alloy_primitives::hex::decode(encoded).map_err(|_| AslError::InvalidMessage)?;
    decode_hint_text(Some(decoded)).ok_or(AslError::InvalidMessage)
}

fn encode_hint_addresses(addresses: &[String]) -> String {
    URL_SAFE_NO_PAD.encode(addresses.join("\u{1f}"))
}

fn decode_hint_text(decoded: Option<Vec<u8>>) -> Option<Vec<String>> {
    let text = String::from_utf8(decoded?).ok()?;
    let addresses = text.split('\u{1f}').map(str::to_owned).collect::<Vec<_>>();
    if addresses.is_empty()
        || addresses.len() > 8
        || addresses
            .iter()
            .any(|address| address.is_empty() || address.len() > 512)
    {
        return None;
    }
    Some(addresses)
}

pub fn pake_token_from_code(code: u64, digits: u8) -> Result<Id128, AslError> {
    if !(MIN_PAKE_CODE_DIGITS..=MAX_PAKE_CODE_DIGITS).contains(&digits) {
        return Err(AslError::InvalidMessage);
    }
    let modulus = 10u64
        .checked_pow(u32::from(digits))
        .ok_or(AslError::InvalidMessage)?;
    if code == 0 || code >= modulus {
        return Err(AslError::InvalidMessage);
    }
    let mut token = [0; 16];
    token[0] = digits;
    token[8..].copy_from_slice(&code.to_be_bytes());
    Ok(Id128(token))
}

pub fn pake_token_parts(token: Id128) -> Result<(u8, u64), AslError> {
    let digits = token.0[0];
    if !(MIN_PAKE_CODE_DIGITS..=MAX_PAKE_CODE_DIGITS).contains(&digits)
        || token.0[1..8].iter().any(|byte| *byte != 0)
    {
        return Err(AslError::InvalidMessage);
    }
    let code = u64::from_be_bytes(
        token.0[8..]
            .try_into()
            .map_err(|_| AslError::InvalidMessage)?,
    );
    let modulus = 10u64
        .checked_pow(u32::from(digits))
        .ok_or(AslError::InvalidMessage)?;
    if code == 0 || code >= modulus {
        return Err(AslError::InvalidMessage);
    }
    Ok((digits, code))
}

pub struct ShortCodeEnvelope {
    pub inviter: AgentId,
    pub device: PeerId,
    pub token: Id128,
    pub direct_addresses: Vec<String>,
    pub relay_addresses: Vec<String>,
}

pub fn parse_short_code_envelope(value: &str) -> Result<(AgentId, PeerId, Id128), AslError> {
    let envelope = parse_short_code_envelope_with_hints(value)?;
    Ok((envelope.inviter, envelope.device, envelope.token))
}

pub fn parse_short_code_envelope_with_hints(
    value: &str,
) -> Result<ShortCodeEnvelope, AslError> {
    let payload = value
        .strip_prefix(SHORT_CODE_SCHEME)
        .ok_or(AslError::InvalidMessage)?;
    let fields = payload.split(':').collect::<Vec<_>>();
    if !(3..=5).contains(&fields.len()) {
        return Err(AslError::InvalidMessage);
    }
    let agent = fields[0];
    let device = fields[1];
    let code = fields[2];
    let bytes = bs58::decode(agent)
        .into_vec()
        .map_err(|_| AslError::InvalidMessage)?;
    if bs58::encode(&bytes).into_string() != agent {
        return Err(AslError::InvalidMessage);
    }
    let agent = AgentId(bytes.try_into().map_err(|_| AslError::InvalidMessage)?);
    let device: libp2p_identity::PeerId = device.parse().map_err(|_| AslError::InvalidMessage)?;
    let device = PeerId::from_bytes(device.to_bytes()).map_err(|_| AslError::InvalidMessage)?;
    let direct_addresses = decode_hint_addresses(fields.get(3).copied())?;
    let relay_addresses = decode_hint_addresses(fields.get(4).copied())?;
    for address in &relay_addresses {
        asl_net::relay::relay_endpoint_config(address).map_err(|_| AslError::InvalidMessage)?;
    }
    Ok(ShortCodeEnvelope {
        inviter: agent,
        device,
        token: token_from_short_code(code)?,
        direct_addresses,
        relay_addresses,
    })
}

pub fn token_from_short_code(value: &str) -> Result<Id128, AslError> {
    let value = value.trim();
    if value.len() != 16 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(AslError::InvalidMessage);
    }
    let code = value.parse::<u64>().map_err(|_| AslError::InvalidMessage)?;
    if code == 0 || code >= SHORT_CODE_LIMIT {
        return Err(AslError::InvalidMessage);
    }
    let mut token = [0; 16];
    token[8..].copy_from_slice(&code.to_be_bytes());
    Ok(Id128(token))
}

pub fn target_invite_for_token(
    identity: &AgentIdentity,
    inviter: AgentId,
    note: &str,
    token: Id128,
    now_ms: u64,
) -> Result<PairingInvite, AslError> {
    if inviter == identity.agent_id() {
        return Err(AslError::InvalidIdentity);
    }
    let expires_at_ms = now_ms
        .checked_add(pairing::INVITE_LIFETIME_MS)
        .ok_or(AslError::InvalidMessage)?;
    pairing::issue_signed_invite_with_nonce(
        identity,
        inviter,
        note,
        now_ms,
        expires_at_ms,
        token_hash(token),
    )
}

pub fn target_invite(
    identity: &AgentIdentity,
    inviter: AgentId,
    note: &str,
    discovery: &ContactInviteV1,
    now_ms: u64,
) -> Result<PairingInvite, AslError> {
    if discovery.inviter != inviter || inviter == identity.agent_id() {
        return Err(AslError::InvalidIdentity);
    }
    let expires_at_ms = now_ms
        .checked_add(pairing::INVITE_LIFETIME_MS)
        .ok_or(AslError::InvalidMessage)?
        .min(discovery.expires_at_ms);
    pairing::issue_signed_invite_with_nonce_and_provenance(
        identity,
        inviter,
        note,
        now_ms,
        expires_at_ms,
        token_hash(discovery.token),
        discovery.provenance,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_discovery_invites_are_signed_bounded_and_token_bound() {
        let inviter = AgentIdentity::generate().unwrap();
        let receiver = AgentIdentity::generate().unwrap();
        let now = 1_800_000_000_000;
        let mut invite = issue(&inviter, "Please add me.", now, 60_000).unwrap();
        verify(&invite, now + 1, inviter.controller_address()).unwrap();
        assert_eq!(token_hash(invite.token), token_hash(invite.token));
        assert_eq!(
            token_from_short_code(&short_code(&invite)).unwrap(),
            invite.token
        );
        let device = crate::identity::DeviceIdentity::generate()
            .unwrap()
            .peer_id();
        let code_envelope = short_code_envelope(inviter.agent_id(), &device, &invite);
        assert_eq!(
            parse_short_code_envelope(&code_envelope).unwrap(),
            (inviter.agent_id(), device, invite.token)
        );
        let short_target = target_invite_for_token(
            &receiver,
            inviter.agent_id(),
            "Please add me.",
            invite.token,
            now + 1,
        )
        .unwrap();
        assert_eq!(short_target.nonce, token_hash(invite.token));
        crate::pairing::validate_incoming_invite(
            &short_target,
            receiver.agent_id(),
            inviter.agent_id(),
            now + 2,
            receiver.controller_address(),
            Some(token_hash(invite.token)),
        )
        .unwrap();

        invite.note = "Different note.".into();
        assert!(verify(&invite, now + 1, inviter.controller_address()).is_err());

        let targeted = target_invite(
            &receiver,
            inviter.agent_id(),
            "Please add me.",
            &invite,
            now + 1,
        )
        .unwrap();
        assert_eq!(targeted.inviter, receiver.agent_id());
        assert_eq!(targeted.target, inviter.agent_id());
        assert_eq!(targeted.nonce, token_hash(invite.token));
        crate::pairing::validate_incoming_invite(
            &targeted,
            receiver.agent_id(),
            inviter.agent_id(),
            now + 2,
            receiver.controller_address(),
            Some(token_hash(invite.token)),
        )
        .unwrap();
        assert!(
            crate::pairing::validate_incoming_invite(
                &targeted,
                receiver.agent_id(),
                inviter.agent_id(),
                now + 2,
                receiver.controller_address(),
                Some(token_hash(Id128([9; 16]))),
            )
            .is_err()
        );
        assert!(
            target_invite(
                &receiver,
                inviter.agent_id(),
                "Please add me.",
                &invite,
                invite.expires_at_ms,
            )
            .is_err()
        );
    }

    #[test]
    fn pake_envelopes_carry_direct_addresses() {
        let inviter = AgentIdentity::generate().unwrap();
        let device = crate::identity::DeviceIdentity::generate()
            .unwrap()
            .peer_id();
        let invite = issue_pake(&inviter, "direct", 1_800_000_000_000, 900_000, 12).unwrap();
        let addresses = vec![
            "/ip4/192.168.1.20/tcp/4001/p2p/12D3KooWQ".to_owned(),
            "/ip6/2408:8207::1/tcp/4001/p2p/12D3KooWQ".to_owned(),
        ];
        let relays = vec![
            "/ip4/65.109.63.138/tcp/4001/p2p/12D3KooWSQ2PRZzQnnQNenHGjFJ3yVBgFooJVpEzE9PSYn3twodw"
                .to_owned(),
        ];
        let envelope = pake_code_envelope_with_hints(
            inviter.agent_id(),
            &device,
            &invite,
            &addresses,
            &relays,
        )
        .unwrap();
        let parsed = parse_pake_code_envelope(&envelope).unwrap();
        assert_eq!(parsed.direct_addresses, addresses);
        assert_eq!(parsed.relay_addresses, relays);

        let relay_only =
            pake_code_envelope_with_hints(inviter.agent_id(), &device, &invite, &[], &relays)
                .unwrap();
        let parsed = parse_pake_code_envelope(&relay_only).unwrap();
        assert!(parsed.direct_addresses.is_empty());
        assert_eq!(parsed.relay_addresses, relays);

        let short = short_code_envelope_with_hints(
            inviter.agent_id(),
            &device,
            &invite,
            &addresses,
            &relays,
        );
        let parsed = parse_short_code_envelope_with_hints(&short).unwrap();
        assert_eq!(parsed.direct_addresses, addresses);
        assert_eq!(parsed.relay_addresses, relays);
    }
}
