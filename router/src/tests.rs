use ql_common::QID;
use ql_wire::{SessionKey, SoftwareCrypto};

use crate::{
    confirm_cookie, open_confirmation, open_packet, seal_cookie, seal_packet, FRAME_HEADER_SIZE,
};

#[test]
fn packet_authentication_covers_the_entire_frame_and_counter() {
    let key = SessionKey([7; SessionKey::SIZE]);
    let packet = seal_packet(&SoftwareCrypto, &key, 4, b"record").unwrap();
    let mut copy = packet.clone();
    assert_eq!(
        open_packet(&SoftwareCrypto, &key, 4, &mut copy).unwrap(),
        b"record"
    );
    assert!(!packet.windows(b"record".len()).any(|w| w == b"record"));

    let mut wrong_nonce = packet.clone();
    assert!(open_packet(&SoftwareCrypto, &key, 5, &mut wrong_nonce).is_err());

    for index in [0, FRAME_HEADER_SIZE, FRAME_HEADER_SIZE + 2] {
        let mut changed = packet.clone();
        changed[index] ^= 1;
        assert!(open_packet(&SoftwareCrypto, &key, 4, &mut changed).is_err());
    }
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
