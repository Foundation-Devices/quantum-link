//! routing protocol for QuantumLink
//!
//! ```text
//!
//! 1. encrypt the transport connection
//! client -> router: IK1 using an ephemeral identity
//! router -> client: IK2
//! client -> router: encrypted confirmation
//!
//! 2. attach identity B to the same connection
//! connection -> router: B's IK1
//! router -> connection: B's IK2 + encrypted cookie
//! connection -> router: cookie + B's proof
//!
//! 3. proof valid: route records for B to the connection
//! ```
//!
//! the cookie holds B's QID, attachment key, connection, and expiry. the router
//! keeps no pending attachment state. replaying IK1 causes work but cannot attach B

mod error;
#[cfg(test)]
mod tests;

use std::borrow::Borrow;

pub use error::Error;
use ql_codec::{Decode, Encode, Reader, Writer};
use ql_common::QID;
use ql_wire::{
    generate_identity, HandshakeId, Ik1, Ik2, IkHandshake, Nonce, PeerBundle, QlAead, QlCrypto,
    QlHandshakeRecord, QlHash, QlIdentity, QlRandom, RecordHeader, RecordType, RouteHeader,
    SessionKey, TransportParams, ENCRYPTED_MESSAGE_AUTH_SIZE,
};

pub const DEFAULT_ADDRESS: &str = "127.0.0.1:7447";
pub const MAX_RECORD_SIZE: usize = 8 * 1024;
pub const FRAME_HEADER_SIZE: usize = 4;
pub const MAX_FRAME_SIZE: usize = 16 * 1024;
const COOKIE_DOMAIN: &[u8] = b"ql-router-cookie-v1";
const CONFIRM_DOMAIN: &[u8] = b"ql-router-confirm-v1";

pub struct TransportHandshake {
    handshake: IkHandshake,
}

impl TransportHandshake {
    pub fn start(crypto: &impl QlCrypto, router: PeerBundle) -> Result<(Self, Vec<u8>), Error> {
        router
            .validate(crypto)
            .map_err(|_| Error::InvalidHandshake)?;
        let identity = generate_identity(crypto, "QL router transport");
        let route = RouteHeader {
            sender: identity.qid,
            recipient: router.qid,
        };
        let mut handshake =
            IkHandshake::new_ik_initiator(crypto, identity, router, TransportParams::default());
        let mut random = [0; 4];
        crypto.fill_random_bytes(&mut random);
        let handshake_id = HandshakeId::decode_bytes(random.as_slice())?;
        let request = ql_wire::encode_record_vec(
            RecordHeader::new(route, RecordType::Handshake),
            &QlHandshakeRecord::Ik1(
                handshake
                    .write_1(crypto, handshake_id)
                    .map_err(|_| Error::InvalidHandshake)?,
            ),
        );
        Ok((Self { handshake }, request))
    }

    pub fn finish(
        mut self,
        crypto: &impl QlCrypto,
        response: &[u8],
    ) -> Result<(TransportRx, TransportTx, Vec<u8>), Error> {
        let TransportResponse {
            header,
            handshake: response,
        } = TransportResponse::decode_bytes(response)?;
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
        let confirmation = seal_packet(crypto, &finalized.tx_key, 0, &[])?;
        Ok((
            TransportRx {
                key: finalized.rx_key,
                counter: 0,
            },
            TransportTx {
                key: finalized.tx_key,
                counter: 1,
            },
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
        let nonce = take_counter(&mut self.counter).ok_or(Error::NonceExhausted)?;
        open_packet(crypto, &self.key, nonce, packet)
    }
}

pub struct TransportTx {
    key: SessionKey,
    counter: u64,
}

impl TransportTx {
    pub fn seal(&mut self, crypto: &impl QlAead, payload: &[u8]) -> Result<Vec<u8>, Error> {
        let nonce = take_counter(&mut self.counter).ok_or(Error::NonceExhausted)?;
        seal_packet(crypto, &self.key, nonce, payload)
    }

    pub fn seal_into(
        &mut self,
        crypto: &impl QlAead,
        buffer: &mut Vec<u8>,
        payload: &[u8],
    ) -> Result<(), Error> {
        let nonce = take_counter(&mut self.counter).ok_or(Error::NonceExhausted)?;
        seal_packet_into(crypto, buffer, &self.key, nonce, payload)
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
        let route = RouteHeader {
            sender: identity.borrow().qid,
            recipient: router.qid,
        };
        let mut handshake =
            IkHandshake::new_ik_initiator(crypto, identity, router, TransportParams::default());
        let mut random = [0; 4];
        crypto.fill_random_bytes(&mut random);
        let handshake_id = HandshakeId::decode_bytes(random.as_slice())?;
        let request = ql_wire::encode_record_vec(
            RecordHeader::new(route, RecordType::Handshake),
            &AttachRecord::Initiate(AttachInitiate {
                handshake: handshake
                    .write_1(crypto, handshake_id)
                    .map_err(|_| Error::InvalidHandshake)?,
            }),
        );
        Ok((Self { route, handshake }, request))
    }

    pub fn finish(mut self, crypto: &impl QlCrypto, challenge: &[u8]) -> Result<Vec<u8>, Error> {
        let (header, response) = decode_attach(challenge)?;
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

#[derive(ql_codec::Codec)]
pub struct TransportResponse {
    pub header: RecordHeader,
    pub handshake: QlHandshakeRecord,
}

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
    pub tag: [u8; ENCRYPTED_MESSAGE_AUTH_SIZE],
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
    pub tag: [u8; ENCRYPTED_MESSAGE_AUTH_SIZE],
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
struct CookieState {
    qid: QID,
    key: SessionKey,
    connection_id: u64,
    expires_at: u64,
}

pub fn decode_attach(bytes: &[u8]) -> Result<(RecordHeader, AttachRecord), Error> {
    let mut reader = Reader::new(bytes);
    Ok((reader.decode()?, reader.decode()?))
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
    let aad = crypto.sha256(&[
        CONFIRM_DOMAIN,
        &cookie.nonce.0,
        &cookie.ciphertext,
        &cookie.tag,
    ]);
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
    let aad = crypto.sha256(&[
        CONFIRM_DOMAIN,
        &confirmation.cookie.nonce.0,
        &confirmation.cookie.ciphertext,
        &confirmation.cookie.tag,
    ]);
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

pub fn seal_packet_into(
    crypto: &impl QlAead,
    buffer: &mut Vec<u8>,
    key: &SessionKey,
    nonce: u64,
    payload: &[u8],
) -> Result<(), Error> {
    let length = payload
        .len()
        .checked_add(ENCRYPTED_MESSAGE_AUTH_SIZE)
        .filter(|length| *length <= MAX_FRAME_SIZE)
        .ok_or(Error::FrameTooLarge)?;
    buffer.clear();
    buffer.reserve(FRAME_HEADER_SIZE + length);
    (length as u32).encode(&mut Writer::new(&mut *buffer));
    buffer.extend_from_slice(payload);
    let (header, body) = buffer.split_at_mut(FRAME_HEADER_SIZE);
    let tag = crypto.aes256_gcm_encrypt(key, &Nonce::from_counter(nonce), header, body);
    buffer.extend_from_slice(&tag);
    Ok(())
}

pub fn open_packet<'a>(
    crypto: &impl QlAead,
    key: &SessionKey,
    nonce: u64,
    packet: &'a mut [u8],
) -> Result<&'a [u8], Error> {
    if packet.len() < FRAME_HEADER_SIZE + ENCRYPTED_MESSAGE_AUTH_SIZE {
        return Err(Error::InvalidFrame);
    }
    let length = u32::decode_bytes(&packet[..FRAME_HEADER_SIZE])?;
    if length as usize != packet.len() - FRAME_HEADER_SIZE {
        return Err(Error::InvalidFrame);
    }
    let (header, rest) = packet.split_at_mut(FRAME_HEADER_SIZE);
    let (payload, tag_bytes) = rest.split_at_mut(rest.len() - ENCRYPTED_MESSAGE_AUTH_SIZE);
    let tag = <[u8; ENCRYPTED_MESSAGE_AUTH_SIZE]>::decode_bytes(&*tag_bytes)?;
    if !crypto.aes256_gcm_decrypt(key, &Nonce::from_counter(nonce), header, payload, &tag) {
        return Err(Error::AuthenticationFailed);
    }
    Ok(&*payload)
}

#[inline]
pub fn take_counter(next: &mut u64) -> Option<u64> {
    let number = *next;
    *next = number.checked_add(1)?;
    Some(number)
}
