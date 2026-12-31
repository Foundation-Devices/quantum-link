use ql_codec::{Decode, Encode, Rest};
use ql_common::QID;
use ql_wire::{
    encode_record_vec, Nonce, QlAead, RecordHeader, RecordType, RouteHeader, SessionKey,
    SoftwareCrypto, AEAD_TAG_SIZE,
};

use crate::{
    confirm_cookie, open_confirmation, open_packet, packet_aad, seal_cookie, seal_packet,
    AttachRecord, Error, NotifyOnline, PacketFrame, PacketKind, TransportRx, TransportTx,
    MAX_FRAME_SIZE,
};

const FRAME_OVERHEAD: usize = 1 + AEAD_TAG_SIZE;

#[test]
fn encrypted_packets_cover_confirm_attach_and_handshakes_and_preserve_counters() {
    let key = SessionKey([7; SessionKey::SIZE]);
    let alice = QID([0x11; QID::SIZE]);
    let bob = QID([0x22; QID::SIZE]);
    let router = QID([0x99; QID::SIZE]);

    let confirm = seal_packet(&SoftwareCrypto, &key, 0, &[]).unwrap();
    assert_eq!(confirm.len(), FRAME_OVERHEAD);
    let mut confirm_copy = confirm.clone();
    assert_eq!(
        open_packet(&SoftwareCrypto, &key, 0, &mut confirm_copy).unwrap(),
        &[]
    );

    let notify = encode_record_vec(
        RecordHeader::new(
            RouteHeader {
                sender: alice,
                recipient: router,
            },
            RecordType::Handshake,
        ),
        &AttachRecord::NotifyOnline(NotifyOnline { peers: vec![bob] }),
    );
    let packet = seal_packet(&SoftwareCrypto, &key, 4, &notify).unwrap();
    assert_eq!(packet.len(), FRAME_OVERHEAD + notify.len());
    assert!(!packet.windows(QID::SIZE).any(|w| w == alice.0));
    assert!(!packet.windows(QID::SIZE).any(|w| w == bob.0));
    let mut copy = packet.clone();
    assert_eq!(
        open_packet(&SoftwareCrypto, &key, 4, &mut copy).unwrap(),
        notify.as_slice()
    );

    let mut wrong_nonce = packet.clone();
    assert!(open_packet(&SoftwareCrypto, &key, 5, &mut wrong_nonce).is_err());

    for index in [0, 1, FRAME_OVERHEAD, packet.len() - 1] {
        let mut changed = packet.clone();
        changed[index] ^= 1;
        assert!(open_packet(&SoftwareCrypto, &key, 4, &mut changed).is_err());
    }

    let body = [0xAB; 128];
    let handshake = encode_record_vec(
        RecordHeader::new(
            RouteHeader {
                sender: alice,
                recipient: bob,
            },
            RecordType::Handshake,
        ),
        &body[..],
    );
    let hs_packet = seal_packet(&SoftwareCrypto, &key, 6, &handshake).unwrap();
    assert!(!hs_packet.windows(body.len()).any(|w| w == body));
    let mut hs_copy = hs_packet.clone();
    assert_eq!(
        open_packet(&SoftwareCrypto, &key, 6, &mut hs_copy).unwrap(),
        handshake.as_slice()
    );

    for len in 0..=FRAME_OVERHEAD + RecordHeader::WIRE_SIZE {
        let mut junk = vec![PacketKind::Session as u8; len];
        assert!(open_packet(&SoftwareCrypto, &key, 0, &mut junk).is_err());
    }

    let mut oversized = vec![0u8; MAX_FRAME_SIZE + 1];
    assert!(matches!(
        open_packet(&SoftwareCrypto, &key, 0, &mut oversized),
        Err(Error::FrameTooLarge)
    ));

    let mut tx = TransportTx {
        key: key.clone(),
        counter: 0,
    };
    let mut rx = TransportRx { key, counter: 0 };
    let huge = vec![0u8; MAX_FRAME_SIZE + 1];
    assert!(matches!(
        tx.seal(&SoftwareCrypto, &huge),
        Err(Error::FrameTooLarge)
    ));
    let mut bad = vec![0u8; 4];
    assert!(rx.open(&SoftwareCrypto, &mut bad).is_err());
    let mut ok = tx.seal(&SoftwareCrypto, &notify).unwrap();
    assert_eq!(
        rx.open(&SoftwareCrypto, &mut ok).unwrap(),
        notify.as_slice()
    );
}

#[test]
fn session_records_encrypt_only_record_header_and_reject_mismatched_kind() {
    let key = SessionKey([7; SessionKey::SIZE]);
    let route = RouteHeader {
        sender: QID([0x11; QID::SIZE]),
        recipient: QID([0x22; QID::SIZE]),
    };
    let body = [0xAB; 128];
    let session = encode_record_vec(RecordHeader::new(route, RecordType::Session), &body[..]);

    let packet = seal_packet(&SoftwareCrypto, &key, 9, &session).unwrap();
    assert_eq!(packet.len(), FRAME_OVERHEAD + session.len());
    assert!(!packet.windows(QID::SIZE).any(|w| w == route.sender.0));
    assert!(!packet.windows(QID::SIZE).any(|w| w == route.recipient.0));
    assert_eq!(
        &packet[FRAME_OVERHEAD + RecordHeader::WIRE_SIZE..],
        &session[RecordHeader::WIRE_SIZE..]
    );

    let mut copy = packet.clone();
    assert_eq!(
        open_packet(&SoftwareCrypto, &key, 9, &mut copy).unwrap(),
        session.as_slice()
    );

    let mut truncated = packet[..packet.len() - 1].to_vec();
    assert!(matches!(
        open_packet(&SoftwareCrypto, &key, 9, &mut truncated),
        Err(Error::AuthenticationFailed)
    ));

    for index in [0, 1, 16, FRAME_OVERHEAD, FRAME_OVERHEAD + 10] {
        let mut changed = packet.clone();
        changed[index] ^= 1;
        assert!(open_packet(&SoftwareCrypto, &key, 9, &mut changed).is_err());
    }

    // a Session frame carrying a Handshake RecordHeader must be rejected
    let handshake = encode_record_vec(RecordHeader::new(route, RecordType::Handshake), &body[..]);
    let mut mismatched = PacketFrame {
        kind: PacketKind::Session,
        tag: [0; AEAD_TAG_SIZE],
        payload: Rest(handshake.as_slice()),
    }
    .encode_vec();
    let aad = packet_aad(PacketKind::Session, mismatched.len() as u32);
    let mut frame = PacketFrame::<Vec<u8>>::decode_bytes_ref(mismatched.as_mut_slice()).unwrap();
    *frame.tag = SoftwareCrypto.aes256_gcm_encrypt(
        &key,
        &Nonce::from_counter(9),
        &aad,
        &mut frame.payload[..RecordHeader::WIRE_SIZE],
    );
    assert!(matches!(
        open_packet(&SoftwareCrypto, &key, 9, &mut mismatched),
        Err(Error::InvalidFrame)
    ));
}

#[test]
fn attachment_cookie_confirms_private_key_possession() {
    let cookie_key = SessionKey([1; SessionKey::SIZE]);
    let qid = QID([2; QID::SIZE]);
    let confirmation_key = SessionKey([3; SessionKey::SIZE]);
    let cookie = seal_cookie(
        &SoftwareCrypto,
        &cookie_key,
        qid,
        confirmation_key.clone(),
        4,
        6,
    );
    let forged = confirm_cookie(
        &SoftwareCrypto,
        &SessionKey([4; SessionKey::SIZE]),
        cookie.clone(),
    );
    assert!(open_confirmation(&SoftwareCrypto, &cookie_key, 4, 5, &forged).is_err());

    let confirmation = confirm_cookie(&SoftwareCrypto, &confirmation_key, cookie);
    assert_eq!(
        open_confirmation(&SoftwareCrypto, &cookie_key, 4, 5, &confirmation).unwrap(),
        qid
    );
    assert!(open_confirmation(&SoftwareCrypto, &cookie_key, 5, 5, &confirmation).is_err());
    assert!(open_confirmation(&SoftwareCrypto, &cookie_key, 4, 6, &confirmation).is_err());

    let mut changed = confirmation;
    changed.tag[0] ^= 1;
    assert!(open_confirmation(&SoftwareCrypto, &cookie_key, 4, 5, &changed).is_err());
}
