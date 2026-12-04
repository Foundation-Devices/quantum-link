//! router side of the transport handshake and of the attachment

use std::fmt;

use ql_codec::{Decode, Encode};
use ql_common::QID;
use ql_wire::{
    FinalizedHandshake, Ik1, Ik2, IkHandshake, QlCrypto, QlHandshakeRecord, QlIdentity,
    RecordHeader, RecordType, RouteHeader, SessionKey, TransportParams, QL_WIRE_VERSION,
};

use crate::protocol::{self, AttachChallenge, AttachRecord, TransportResponse};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    Protocol(protocol::Error),
    Wire(ql_wire::Error),
    UnexpectedHeader,
    UnexpectedRecord,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => error.fmt(f),
            Self::Wire(error) => error.fmt(f),
            Self::UnexpectedHeader => f.write_str("unexpected record header"),
            Self::UnexpectedRecord => f.write_str("unexpected handshake record"),
        }
    }
}

impl std::error::Error for Error {}

impl From<protocol::Error> for Error {
    fn from(error: protocol::Error) -> Self {
        Self::Protocol(error)
    }
}

impl From<ql_codec::Error> for Error {
    fn from(error: ql_codec::Error) -> Self {
        Self::Protocol(error.into())
    }
}

impl From<ql_wire::Error> for Error {
    fn from(error: ql_wire::Error) -> Self {
        Self::Wire(error)
    }
}

pub struct Transport {
    pub tx_key: SessionKey,
    pub rx_key: SessionKey,
    pub response: Vec<u8>,
}

pub enum Attach {
    /// payload of an `Attach` packet
    Challenge(Vec<u8>),
    Attached(QID),
}

pub struct Server {
    identity: QlIdentity,
    cookie_key: SessionKey,
    /// in the unit of `now`
    cookie_ttl: u64,
}

impl Server {
    pub fn new(identity: QlIdentity, cookie_key: SessionKey, cookie_ttl: u64) -> Self {
        Self {
            identity,
            cookie_key,
            cookie_ttl,
        }
    }

    pub fn identity(&self) -> &QlIdentity {
        &self.identity
    }

    pub fn accept_transport(
        &self,
        crypto: &impl QlCrypto,
        request: &[u8],
    ) -> Result<Transport, Error> {
        let TransportResponse { header, handshake } = TransportResponse::decode_bytes(request)?;
        self.check(header)?;
        let QlHandshakeRecord::Ik1(ik1) = handshake else {
            return Err(Error::UnexpectedRecord);
        };
        let (ik2, finalized) = self.respond(crypto, header, &ik1)?;
        let response = TransportResponse {
            header: reply_header(header),
            handshake: QlHandshakeRecord::Ik2(ik2),
        }
        .encode_vec();
        Ok(Transport {
            tx_key: finalized.tx_key,
            rx_key: finalized.rx_key,
            response,
        })
    }

    pub fn attach(
        &self,
        crypto: &impl QlCrypto,
        connection_id: u64,
        now: u64,
        payload: &[u8],
    ) -> Result<Attach, Error> {
        let (header, record) = protocol::decode_attach(payload)?;
        self.check(header)?;
        match record {
            AttachRecord::Initiate(ik1) => {
                let (ik2, finalized) = self.respond(crypto, header, &ik1)?;
                let cookie = protocol::seal_cookie(
                    crypto,
                    &self.cookie_key,
                    finalized.remote_bundle.qid,
                    finalized.rx_key,
                    connection_id,
                    now + self.cookie_ttl,
                );
                let challenge = ql_wire::encode_record_vec(
                    reply_header(header),
                    &AttachRecord::Challenge(AttachChallenge {
                        handshake: ik2,
                        cookie,
                    }),
                );
                Ok(Attach::Challenge(challenge))
            }
            AttachRecord::Confirm(confirmation) => {
                let qid = protocol::open_confirmation(
                    crypto,
                    &self.cookie_key,
                    connection_id,
                    now,
                    &confirmation,
                )?;
                if header.route.sender != qid {
                    return Err(Error::UnexpectedHeader);
                }
                Ok(Attach::Attached(qid))
            }
            AttachRecord::Challenge(_) => Err(Error::UnexpectedRecord),
        }
    }

    fn respond(
        &self,
        crypto: &impl QlCrypto,
        header: RecordHeader,
        ik1: &Ik1,
    ) -> Result<(Ik2, FinalizedHandshake), Error> {
        let mut handshake =
            IkHandshake::new_ik_responder(crypto, &self.identity, None, TransportParams::default());
        handshake.read_1(crypto, header.route, ik1)?;
        let ik2 = handshake.write_2(crypto, ik1.handshake_id)?;
        Ok((ik2, handshake.finalize(crypto)?))
    }

    fn check(&self, header: RecordHeader) -> Result<(), Error> {
        if header.version != QL_WIRE_VERSION
            || header.record_type != RecordType::Handshake
            || header.route.recipient != self.identity.qid
        {
            return Err(Error::UnexpectedHeader);
        }
        Ok(())
    }
}

fn reply_header(request: RecordHeader) -> RecordHeader {
    RecordHeader::new(
        RouteHeader {
            sender: request.route.recipient,
            recipient: request.route.sender,
        },
        RecordType::Handshake,
    )
}

#[cfg(test)]
mod tests;
