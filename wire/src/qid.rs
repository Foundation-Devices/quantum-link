use ql_common::QID;

use crate::{KemPublicKey, QlHash};

pub fn derive_qid(crypto: &impl QlHash, public_key: &KemPublicKey) -> QID {
    let digest = crypto.sha256(&[
        b"quantum-link qid v1",
        public_key.suite().tag(),
        public_key.as_bytes(),
    ]);
    let mut qid = [0u8; QID::SIZE];
    qid.copy_from_slice(&digest[..QID::SIZE]);
    QID(qid)
}
