//! routing protocol for QuantumLink
//!
//! ```text
//! 1. encrypt the transport connection
//! client -> router: IK1 using an ephemeral identity
//! router -> client: IK2
//! client -> router: encrypted empty confirmation
//!
//! 2. attach identity B to the same connection
//! connection -> router: B's AttachRecord::Initiate addressed to router
//! router -> connection: AttachRecord::Challenge addressed to B
//! connection -> router: AttachRecord::Confirm addressed to router
//!
//! 3. proof valid: route ql-wire records for B to the connection
//! ```
//!
//! the cookie holds B's QID, attachment key, connection, and expiry. the router
//! keeps no pending attachment state. replaying Initiate causes work but cannot attach B

mod error;
#[cfg(test)]
mod tests;

use std::borrow::Borrow;

pub use error::Error;
use ql_codec::{Decode, Encode, Reader, Rest, Writer};
use ql_common::QID;
use ql_wire::{
    generate_identity, AeadTag, HandshakeId, Ik1, Ik2, IkHandshake, Nonce, PeerBundle, QlAead,
    QlCrypto, QlHandshakeRecord, QlHash, QlIdentity, QlRandom, RecordHeader, RecordType,
    RouteHeader, SessionKey, TransportParams, AEAD_TAG_SIZE, QL_WIRE_VERSION,
};

/// maximum encoded router frame size in bytes, including the 17 byte envelope overhead
pub const MAX_FRAME_SIZE: usize = 16 * 1024;
const COOKIE_DOMAIN: &[u8] = b"ql-router-cookie-v1";
const CONFIRM_DOMAIN: &[u8] = b"ql-router-confirm-v1";

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
#[repr(u8)]
pub enum AttachRecord {
    #[codec(unknown)]
    Unknown = 0,
    Initiate(AttachInitiate) = 1,
    Challenge(AttachChallenge) = 2,
    Confirm(AttachConfirm) = 3,
    NotifyOnline(NotifyOnline) = 4,
    PeerOnline(PeerOnline) = 5,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
pub struct AttachInitiate {
    pub handshake: Ik1,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
pub struct AttachChallenge {
    pub handshake: Ik2,
    pub cookie: AttachCookie,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
pub struct AttachConfirm {
    pub cookie: AttachCookie,
    pub tag: AeadTag,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
pub struct NotifyOnline {
    pub peers: Vec<QID>,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
pub struct PeerOnline {
    pub peer: QID,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
pub struct AttachCookie {
    pub nonce: Nonce,
    pub ciphertext: Vec<u8>,
    pub tag: AeadTag,
}

pub struct TransportHandshake {
    handshake: IkHandshake,
}

impl TransportHandshake {
    pub fn start(crypto: &impl QlCrypto, router: PeerBundle) -> Result<(Self, Vec<u8>), Error> {
        let identity = generate_identity(crypto, "QL router transport");
        let (route, handshake, ik1) = start_ik(crypto, identity, router)?;
        let request = ql_wire::encode_record_vec(
            RecordHeader::new(route, RecordType::Handshake),
            &QlHandshakeRecord::Ik1(ik1),
        );
        Ok((Self { handshake }, request))
    }

    pub fn finish(
        mut self,
        crypto: &impl QlCrypto,
        response: &[u8],
    ) -> Result<(TransportRx, TransportTx, Vec<u8>), Error> {
        let mut reader = Reader::new(response);
        let header: RecordHeader = reader.decode()?;
        let response: QlHandshakeRecord = reader.decode()?;
        if !reader.is_empty()
            || header.version != QL_WIRE_VERSION
            || header.record_type != RecordType::Handshake
        {
            return Err(Error::InvalidHandshake);
        }
        let QlHandshakeRecord::Ik2(response) = response else {
            return Err(Error::UnexpectedRecord);
        };
        self.handshake
            .read_2(crypto, header.route, &response)
            .map_err(|_| Error::InvalidHandshake)?;
        let finalized = self
            .handshake
            .finalize(crypto)
            .map_err(|_| Error::InvalidHandshake)?;
        let mut tx = TransportTx {
            key: finalized.tx_key,
            counter: 0,
        };
        let confirmation = tx.seal(crypto, &[])?;
        Ok((
            TransportRx {
                key: finalized.rx_key,
                counter: 0,
            },
            tx,
            confirmation,
        ))
    }
}

pub struct TransportRx {
    key: SessionKey,
    counter: u64,
}

impl TransportRx {
    pub fn open<'a>(
        &mut self,
        crypto: &impl QlAead,
        packet: &'a mut [u8],
    ) -> Result<&'a [u8], Error> {
        let next = self.counter.checked_add(1).ok_or(Error::NonceExhausted)?;
        let opened = open_packet(crypto, &self.key, self.counter, packet)?;
        self.counter = next;
        Ok(opened)
    }
}

pub struct TransportTx {
    key: SessionKey,
    counter: u64,
}

impl TransportTx {
    pub fn seal(&mut self, crypto: &impl QlAead, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let mut buffer = Vec::new();
        self.seal_into(crypto, &mut buffer, payload)?;
        Ok(buffer)
    }

    pub fn seal_into(
        &mut self,
        crypto: &impl QlAead,
        buffer: &mut Vec<u8>,
        payload: &[u8],
    ) -> Result<(), Error> {
        let next = self.counter.checked_add(1).ok_or(Error::NonceExhausted)?;
        seal_packet_into(crypto, buffer, &self.key, self.counter, payload)?;
        self.counter = next;
        Ok(())
    }
}

pub struct AttachHandshake<I: Borrow<QlIdentity> = QlIdentity> {
    route: RouteHeader,
    handshake: IkHandshake<I>,
}

impl<I: Borrow<QlIdentity>> AttachHandshake<I> {
    pub fn start(
        crypto: &impl QlCrypto,
        identity: I,
        router: PeerBundle,
    ) -> Result<(Self, Vec<u8>), Error> {
        let (route, handshake, ik1) = start_ik(crypto, identity, router)?;
        let request = ql_wire::encode_record_vec(
            RecordHeader::new(route, RecordType::Handshake),
            &AttachRecord::Initiate(AttachInitiate { handshake: ik1 }),
        );
        Ok((Self { route, handshake }, request))
    }

    pub fn finish(mut self, crypto: &impl QlCrypto, challenge: &[u8]) -> Result<Vec<u8>, Error> {
        let (header, response) = decode_attach(challenge)?;
        if header.version != QL_WIRE_VERSION || header.record_type != RecordType::Handshake {
            return Err(Error::InvalidHandshake);
        }
        let AttachRecord::Challenge(AttachChallenge {
            handshake: response,
            cookie,
        }) = response
        else {
            return Err(Error::UnexpectedRecord);
        };
        self.handshake
            .read_2(crypto, header.route, &response)
            .map_err(|_| Error::InvalidHandshake)?;
        let finalized = self
            .handshake
            .finalize(crypto)
            .map_err(|_| Error::InvalidHandshake)?;
        let confirmation = confirm_cookie(crypto, &finalized.tx_key, cookie);
        Ok(ql_wire::encode_record_vec(
            RecordHeader::new(self.route, RecordType::Handshake),
            &AttachRecord::Confirm(confirmation),
        ))
    }
}

pub fn decode_attach(bytes: &[u8]) -> Result<(RecordHeader, AttachRecord), Error> {
    let mut reader = Reader::new(bytes);
    let header = reader.decode()?;
    let record = reader.decode()?;
    if !reader.is_empty() {
        return Err(Error::InvalidFrame);
    }
    Ok((header, record))
}

pub fn seal_packet(
    crypto: &impl QlAead,
    key: &SessionKey,
    nonce: u64,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut buffer = Vec::new();
    seal_packet_into(crypto, &mut buffer, key, nonce, payload)?;
    Ok(buffer)
}

/// seals a router frame: Session records encrypt only RecordHeader and leave the E2E body untouched
pub fn seal_packet_into(
    crypto: &impl QlAead,
    buffer: &mut Vec<u8>,
    key: &SessionKey,
    nonce: u64,
    payload: &[u8],
) -> Result<(), Error> {
    let kind = match RecordHeader::decode_bytes(payload) {
        Ok(header)
            if header.version == QL_WIRE_VERSION && header.record_type == RecordType::Session =>
        {
            PacketKind::Session
        }
        _ => PacketKind::Encrypted,
    };
    let frame = PacketFrame {
        kind,
        tag: [0; AEAD_TAG_SIZE],
        payload: Rest(payload),
    };
    let total = frame.encoded_len();
    if total > MAX_FRAME_SIZE {
        return Err(Error::FrameTooLarge);
    }
    buffer.clear();
    buffer.reserve(total);
    frame.encode(&mut Writer::new(&mut *buffer));
    let mut frame = PacketFrame::<Vec<u8>>::decode_bytes_ref(buffer.as_mut_slice())?;
    let sealed = match kind {
        PacketKind::Encrypted => frame.payload.as_mut(),
        PacketKind::Session => &mut frame.payload[..RecordHeader::WIRE_SIZE],
    };
    *frame.tag = crypto.aes256_gcm_encrypt(
        key,
        &Nonce::from_counter(nonce),
        &packet_aad(kind, total as u32),
        sealed,
    );
    Ok(())
}

/// opens a router frame in place and returns the inner record bytes
pub fn open_packet<'a>(
    crypto: &impl QlAead,
    key: &SessionKey,
    nonce: u64,
    packet: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    if packet.len() > MAX_FRAME_SIZE {
        return Err(Error::FrameTooLarge);
    }
    let length = packet.len() as u32;
    let mut frame = PacketFrame::<Vec<u8>>::decode_bytes_ref(packet)?;
    let sealed = match frame.kind {
        PacketKind::Encrypted => frame.payload.as_mut(),
        PacketKind::Session => frame
            .payload
            .get_mut(..RecordHeader::WIRE_SIZE)
            .ok_or(Error::InvalidFrame)?,
    };
    if !crypto.aes256_gcm_decrypt(
        key,
        &Nonce::from_counter(nonce),
        &packet_aad(frame.kind, length),
        sealed,
        &frame.tag,
    ) {
        return Err(Error::AuthenticationFailed);
    }
    if frame.kind == PacketKind::Session {
        let header = RecordHeader::decode_bytes(frame.payload.as_ref())?;
        if header.version != QL_WIRE_VERSION || header.record_type != RecordType::Session {
            return Err(Error::InvalidFrame);
        }
    }
    Ok(frame.payload.0)
}

pub fn seal_cookie(
    crypto: &(impl QlAead + QlRandom),
    key: &SessionKey,
    qid: QID,
    confirmation_key: SessionKey,
    connection_id: u64,
    expires_at: u64,
) -> AttachCookie {
    let mut nonce = Nonce([0; Nonce::SIZE]);
    crypto.fill_random_bytes(&mut nonce.0);
    let mut ciphertext = CookieState {
        qid,
        key: confirmation_key,
        connection_id,
        expires_at,
    }
    .encode_vec();
    let tag = crypto.aes256_gcm_encrypt(key, &nonce, COOKIE_DOMAIN, &mut ciphertext);
    AttachCookie {
        nonce,
        ciphertext,
        tag,
    }
}

pub fn confirm_cookie(
    crypto: &(impl QlAead + QlHash),
    key: &SessionKey,
    cookie: AttachCookie,
) -> AttachConfirm {
    let aad = confirm_aad(crypto, &cookie);
    let tag = crypto.aes256_gcm_encrypt(key, &Nonce::from_counter(0), &aad, &mut []);
    AttachConfirm { cookie, tag }
}

pub fn open_confirmation(
    crypto: &(impl QlAead + QlHash),
    key: &SessionKey,
    connection_id: u64,
    now: u64,
    confirmation: &AttachConfirm,
) -> Result<QID, Error> {
    let mut state = confirmation.cookie.ciphertext.clone();
    if !crypto.aes256_gcm_decrypt(
        key,
        &confirmation.cookie.nonce,
        COOKIE_DOMAIN,
        &mut state,
        &confirmation.cookie.tag,
    ) {
        return Err(Error::AuthenticationFailed);
    }
    let state = CookieState::decode_bytes(state.as_slice())?;
    if state.connection_id != connection_id {
        return Err(Error::WrongConnection);
    }
    if state.expires_at <= now {
        return Err(Error::ExpiredCookie);
    }
    let aad = confirm_aad(crypto, &confirmation.cookie);
    if !crypto.aes256_gcm_decrypt(
        &state.key,
        &Nonce::from_counter(0),
        &aad,
        &mut [],
        &confirmation.tag,
    ) {
        return Err(Error::AuthenticationFailed);
    }
    Ok(state.qid)
}

fn start_ik<I: Borrow<QlIdentity>>(
    crypto: &impl QlCrypto,
    identity: I,
    router: PeerBundle,
) -> Result<(RouteHeader, IkHandshake<I>, Ik1), Error> {
    router
        .validate(crypto)
        .map_err(|_| Error::InvalidHandshake)?;
    let route = RouteHeader {
        sender: identity.borrow().qid,
        recipient: router.qid,
    };
    let mut handshake =
        IkHandshake::new_ik_initiator(crypto, identity, router, TransportParams::default());
    let mut random = [0; 4];
    crypto.fill_random_bytes(&mut random);
    let handshake_id = HandshakeId(u32::from_le_bytes(random));
    let ik1 = handshake
        .write_1(crypto, handshake_id)
        .map_err(|_| Error::InvalidHandshake)?;
    Ok((route, handshake, ik1))
}

fn confirm_aad(crypto: &impl QlHash, cookie: &AttachCookie) -> [u8; 32] {
    crypto.sha256(&[
        CONFIRM_DOMAIN,
        &cookie.nonce.0,
        &cookie.ciphertext,
        &cookie.tag,
    ])
}

fn packet_aad(kind: PacketKind, length: u32) -> [u8; 5] {
    let len = length.to_le_bytes();
    [kind as u8, len[0], len[1], len[2], len[3]]
}

#[derive(ql_codec::Codec)]
#[codec(frozen)]
struct PacketFrame<B> {
    kind: PacketKind,
    tag: AeadTag,
    payload: Rest<B>,
}

#[derive(Clone, Copy, PartialEq, Eq, ql_codec::Codec)]
#[codec(frozen)]
#[repr(u8)]
enum PacketKind {
    Encrypted = 1,
    Session = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
struct CookieState {
    qid: QID,
    key: SessionKey,
    connection_id: u64,
    expires_at: u64,
}
