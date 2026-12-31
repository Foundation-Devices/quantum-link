use ql_codec::{Decode, Encode, Output, Reader, Rest, Writer};
use ql_common::QID;

use crate::{
    handshake::{Ik1, Ik2, Xx1, Xx2, Xx3, Xx4},
    AeadTag, Error, RouteHeader, SessionHeader, QL_WIRE_VERSION,
};

pub fn encode_record<T: Encode + ?Sized>(
    out: &mut Writer<impl Output>,
    header: RecordHeader,
    body: &T,
) {
    header.encode(out);
    body.encode(out);
}

pub fn encode_record_vec<T: Encode + ?Sized>(header: RecordHeader, body: &T) -> Vec<u8> {
    let mut out = Writer::new(Vec::with_capacity(
        header.encoded_len() + body.encoded_len(),
    ));
    encode_record(&mut out, header, body);
    out.into_inner()
}

pub fn decode_record<'a, T: Decode<&'a [u8]>>(
    bytes: &'a [u8],
) -> Result<(RecordHeader, T::Ref), Error> {
    let mut reader = Reader::new(bytes);
    Ok((reader.decode()?, reader.decode_ref::<T>()?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ql_codec::Codec)]
#[codec(frozen)]
pub struct RecordHeader {
    pub version: u8,
    pub route: RouteHeader,
    pub record_type: RecordType,
}

impl RecordHeader {
    pub const WIRE_SIZE: usize = size_of::<u8>() + QID::SIZE * 2 + size_of::<u8>();

    pub fn new(route: RouteHeader, record_type: RecordType) -> Self {
        Self {
            version: QL_WIRE_VERSION,
            route,
            record_type,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ql_codec::Codec)]
#[codec(frozen)]
pub enum RecordType {
    Handshake = 1,
    Session = 2,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
#[codec(frozen, discriminants = HandshakeKind)]
#[repr(u8)]
pub enum QlHandshakeRecord {
    Ik1(Ik1) = 1,
    Ik2(Ik2) = 2,
    Kk1(Ik1) = 3,
    Kk2(Ik2) = 4,
    Xx1(Xx1) = 5,
    Xx2(Xx2) = 6,
    Xx3(Xx3) = 7,
    Xx4(Xx4) = 8,
}

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
#[codec(frozen)]
pub struct QlSessionRecord<B> {
    pub header: SessionHeader,
    pub tag: AeadTag,
    pub ciphertext: Rest<B>,
}
