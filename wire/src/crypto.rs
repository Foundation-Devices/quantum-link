use crate::{
    Error, KemCiphertext, KemKeyPair, KemPrivateKey, KemPublicKey, KemSuite, SessionKey,
    ENCRYPTED_MESSAGE_AUTH_SIZE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ql_codec::Codec)]
#[codec(frozen)]
#[repr(transparent)]
pub struct Nonce(pub [u8; Nonce::SIZE]);

impl Nonce {
    pub const SIZE: usize = 12;

    pub fn from_counter(counter: u64) -> Self {
        let mut nonce = [0u8; Self::SIZE];
        nonce[4..].copy_from_slice(&counter.to_le_bytes());
        Self(nonce)
    }
}

pub trait QlRandom {
    fn fill_random_bytes(&self, out: &mut [u8]);
}

pub trait QlHash {
    fn sha256(&self, parts: &[&[u8]]) -> [u8; 32];
}

pub trait QlAead {
    fn aes256_gcm_encrypt(
        &self,
        key: &SessionKey,
        nonce: &Nonce,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> [u8; ENCRYPTED_MESSAGE_AUTH_SIZE];

    fn aes256_gcm_decrypt(
        &self,
        key: &SessionKey,
        nonce: &Nonce,
        aad: &[u8],
        buffer: &mut [u8],
        auth_tag: &[u8; ENCRYPTED_MESSAGE_AUTH_SIZE],
    ) -> bool;
}

pub trait QlKem {
    fn kem_generate_keypair(&self, suite: KemSuite) -> KemKeyPair;

    fn kem_public_key(&self, private_key: &KemPrivateKey) -> Result<KemPublicKey, Error>;

    fn kem_encapsulate(
        &self,
        public_key: &KemPublicKey,
    ) -> Result<(KemCiphertext, SessionKey), Error>;

    fn kem_decapsulate(
        &self,
        private_key: &KemPrivateKey,
        public_key: &KemPublicKey,
        ciphertext: &KemCiphertext,
    ) -> Result<SessionKey, Error>;
}

pub trait QlCrypto: QlRandom + QlHash + QlAead + QlKem {}

impl<T> QlCrypto for T where T: QlRandom + QlHash + QlAead + QlKem {}
