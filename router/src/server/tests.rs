use ql_codec::Decode;
use ql_wire::{encode_record_vec, generate_identity, HandshakeId, PeerBundle, SoftwareCrypto};

use super::*;

const NOW: u64 = 1_000;
const COOKIE_TTL: u64 = 10;

fn server() -> Server {
    let identity = generate_identity(&SoftwareCrypto, "router");
    Server::new(identity, SessionKey([1; SessionKey::SIZE]), COOKIE_TTL)
}

fn initiator(identity: &QlIdentity, server: &PeerBundle) -> IkHandshake<QlIdentity> {
    IkHandshake::new_ik_initiator(
        &SoftwareCrypto,
        identity.clone(),
        server.clone(),
        TransportParams::default(),
    )
}

fn handshake_header(sender: QID, recipient: QID) -> RecordHeader {
    RecordHeader::new(RouteHeader { sender, recipient }, RecordType::Handshake)
}

fn transport_request(
    identity: &QlIdentity,
    server: &PeerBundle,
) -> (IkHandshake<QlIdentity>, Vec<u8>) {
    let mut handshake = initiator(identity, server);
    let ik1 = handshake.write_1(&SoftwareCrypto, HandshakeId(1)).unwrap();
    let request = TransportResponse {
        header: handshake_header(identity.qid, server.qid),
        handshake: QlHandshakeRecord::Ik1(ik1),
    }
    .encode_vec();
    (handshake, request)
}

fn initiate(identity: &QlIdentity, server: &PeerBundle) -> (IkHandshake<QlIdentity>, Vec<u8>) {
    let mut handshake = initiator(identity, server);
    let ik1 = handshake.write_1(&SoftwareCrypto, HandshakeId(1)).unwrap();
    let record = encode_record_vec(
        handshake_header(identity.qid, server.qid),
        &AttachRecord::Initiate(ik1),
    );
    (handshake, record)
}

fn confirm(server: &Server, identity: &QlIdentity, sender: QID, connection_id: u64) -> Vec<u8> {
    let bundle = server.identity().bundle();
    let (mut handshake, request) = initiate(identity, &bundle);
    let Attach::Challenge(challenge) = server
        .attach(&SoftwareCrypto, connection_id, NOW, &request)
        .unwrap()
    else {
        panic!("expected a challenge");
    };
    let (
        header,
        AttachRecord::Challenge(AttachChallenge {
            handshake: ik2,
            cookie,
        }),
    ) = protocol::decode_attach(&challenge).unwrap()
    else {
        panic!("expected a challenge record");
    };
    handshake
        .read_2(&SoftwareCrypto, header.route, &ik2)
        .unwrap();
    let finalized = handshake.finalize(&SoftwareCrypto).unwrap();
    let confirmation = protocol::confirm_cookie(&SoftwareCrypto, &finalized.tx_key, cookie);
    encode_record_vec(
        handshake_header(sender, bundle.qid),
        &AttachRecord::Confirm(confirmation),
    )
}

#[test]
fn transport_keys_match_the_initiator() {
    let server = server();
    let client = generate_identity(&SoftwareCrypto, "client");
    let (mut handshake, request) = transport_request(&client, &server.identity().bundle());

    let transport = server.accept_transport(&SoftwareCrypto, &request).unwrap();
    let TransportResponse {
        header,
        handshake: QlHandshakeRecord::Ik2(ik2),
    } = TransportResponse::decode_bytes(transport.response.as_slice()).unwrap()
    else {
        panic!("expected IK2");
    };
    handshake
        .read_2(&SoftwareCrypto, header.route, &ik2)
        .unwrap();
    let finalized = handshake.finalize(&SoftwareCrypto).unwrap();
    assert_eq!(finalized.tx_key, transport.rx_key);
    assert_eq!(finalized.rx_key, transport.tx_key);
}

#[test]
fn transport_rejects_a_request_for_another_router() {
    let server = server();
    let client = generate_identity(&SoftwareCrypto, "client");
    let other = generate_identity(&SoftwareCrypto, "other").bundle();
    let (_, request) = transport_request(&client, &other);

    assert_eq!(
        server.accept_transport(&SoftwareCrypto, &request).err(),
        Some(Error::UnexpectedHeader)
    );
}

#[test]
fn transport_rejects_trailing_bytes() {
    let server = server();
    let client = generate_identity(&SoftwareCrypto, "client");
    let (_, mut request) = transport_request(&client, &server.identity().bundle());
    request.push(0);

    assert!(server.accept_transport(&SoftwareCrypto, &request).is_err());
}

#[test]
fn attachment_binds_the_qid_to_one_connection_until_the_cookie_expires() {
    let server = server();
    let identity = generate_identity(&SoftwareCrypto, "device");
    let confirmation = confirm(&server, &identity, identity.qid, 7);

    let attach =
        |connection_id, now| server.attach(&SoftwareCrypto, connection_id, now, &confirmation);
    assert!(matches!(attach(7, NOW + 1), Ok(Attach::Attached(qid)) if qid == identity.qid));
    assert!(attach(8, NOW + 1).is_err());
    assert!(attach(7, NOW + COOKIE_TTL).is_err());
}

#[test]
fn attachment_rejects_a_qid_without_its_private_key() {
    let server = server();
    let victim = generate_identity(&SoftwareCrypto, "victim");
    let mut attacker = generate_identity(&SoftwareCrypto, "attacker");
    attacker.qid = victim.qid;
    let (_, request) = initiate(&attacker, &server.identity().bundle());

    assert!(server.attach(&SoftwareCrypto, 1, NOW, &request).is_err());
}

#[test]
fn attachment_rejects_a_confirmation_under_another_route() {
    let server = server();
    let alice = generate_identity(&SoftwareCrypto, "alice");
    let mallory = generate_identity(&SoftwareCrypto, "mallory");
    let confirmation = confirm(&server, &mallory, alice.qid, 1);

    assert_eq!(
        server.attach(&SoftwareCrypto, 1, NOW, &confirmation).err(),
        Some(Error::UnexpectedHeader)
    );
}
