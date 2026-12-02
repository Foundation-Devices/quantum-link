use core::sync::atomic::{compiler_fence, Ordering};

use ql_codec::{ByteSlice, DecodeValue, Encode, Output, Reader, Writer};

use crate::{Error, QlHash};

const SHARED_SECRET_SIZE: usize = 32;
const X25519_KEY_SIZE: usize = 32;
const ML_KEM_1024_PUBLIC_KEY_SIZE: usize = 1568;
const ML_KEM_1024_PRIVATE_KEY_SIZE: usize = 3168;
const ML_KEM_1024_CIPHERTEXT_SIZE: usize = 1568;
const X25519_ML_KEM_1024_COMBINER_DOMAIN: &[u8] = b"ql-kem:x25519-ml-kem-1024:v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, ql_codec::Codec)]
#[codec(frozen)]
#[repr(u8)]
pub enum KemSuite {
    X25519MlKem1024 = 1,
}

impl KemSuite {
    pub const DEFAULT: Self = Self::X25519MlKem1024;

    pub const fn tag(self) -> &'static [u8] {
        match self {
            Self::X25519MlKem1024 => b"x25519-ml-kem-1024",
        }
    }

    pub const fn public_key_len(self) -> usize {
        match self {
            Self::X25519MlKem1024 => X25519_KEY_SIZE + ML_KEM_1024_PUBLIC_KEY_SIZE,
        }
    }

    pub const fn private_key_len(self) -> usize {
        match self {
            Self::X25519MlKem1024 => X25519_KEY_SIZE + ML_KEM_1024_PRIVATE_KEY_SIZE,
        }
    }

    pub const fn ciphertext_len(self) -> usize {
        match self {
            Self::X25519MlKem1024 => X25519_KEY_SIZE + ML_KEM_1024_CIPHERTEXT_SIZE,
        }
    }
}

pub fn combine_x25519_mlkem1024_shared_secret(
    hash: &impl QlHash,
    mlkem_ss: &[u8; SHARED_SECRET_SIZE],
    x25519_ss: &[u8; SHARED_SECRET_SIZE],
    x25519_ct: &[u8; X25519_KEY_SIZE],
    mlkem_ct: &[u8; ML_KEM_1024_CIPHERTEXT_SIZE],
    x25519_pk: &[u8; X25519_KEY_SIZE],
    mlkem_pk: &[u8; ML_KEM_1024_PUBLIC_KEY_SIZE],
) -> SessionKey {
    SessionKey(hash.sha256(&[
        X25519_ML_KEM_1024_COMBINER_DOMAIN,
        mlkem_ss,
        x25519_ss,
        x25519_ct,
        mlkem_ct,
        x25519_pk,
        mlkem_pk,
    ]))
}

#[derive(Clone, PartialEq, Eq, Hash, ql_codec::Codec)]
#[codec(frozen)]
pub struct SessionKey(pub [u8; SessionKey::SIZE]);

impl std::fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionKey(<redacted>)")
    }
}

impl SessionKey {
    pub const SIZE: usize = SHARED_SECRET_SIZE;

    pub const fn as_bytes(&self) -> &[u8; Self::SIZE] {
        &self.0
    }
}

impl AsRef<[u8]> for SessionKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KemPublicKey {
    suite: KemSuite,
    bytes: Box<[u8]>,
}

impl KemPublicKey {
    pub fn new(suite: KemSuite, bytes: Box<[u8]>) -> Result<Self, Error> {
        if bytes.len() != suite.public_key_len() {
            return Err(Error::InvalidPayload);
        }
        Ok(Self { suite, bytes })
    }

    pub const fn suite(&self) -> KemSuite {
        self.suite
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl Encode for KemPublicKey {
    fn encoded_len(&self) -> usize {
        self.suite.encoded_len() + self.bytes.len()
    }

    fn encode(&self, out: &mut Writer<impl Output>) {
        self.suite.encode(out);
        out.put_slice(&self.bytes);
    }
}

impl DecodeValue for KemPublicKey {
    fn decode_value<B: ByteSlice>(reader: &mut Reader<B>) -> Result<Self, ql_codec::Error> {
        let suite: KemSuite = reader.decode()?;
        let bytes = reader.take_n(suite.public_key_len())?;
        Ok(Self {
            suite,
            bytes: Box::from(&*bytes),
        })
    }
}

impl Drop for KemPublicKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KemPrivateKey {
    suite: KemSuite,
    bytes: Box<[u8]>,
}

impl std::fmt::Debug for KemPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemPrivateKey(<redacted>)")
    }
}

impl KemPrivateKey {
    pub fn new(suite: KemSuite, bytes: Box<[u8]>) -> Result<Self, Error> {
        if bytes.len() != suite.private_key_len() {
            return Err(Error::InvalidPayload);
        }
        Ok(Self { suite, bytes })
    }

    pub const fn suite(&self) -> KemSuite {
        self.suite
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl Encode for KemPrivateKey {
    fn encoded_len(&self) -> usize {
        self.suite.encoded_len() + self.bytes.len()
    }

    fn encode(&self, out: &mut Writer<impl Output>) {
        self.suite.encode(out);
        out.put_slice(&self.bytes);
    }
}

impl DecodeValue for KemPrivateKey {
    fn decode_value<B: ByteSlice>(reader: &mut Reader<B>) -> Result<Self, ql_codec::Error> {
        let suite: KemSuite = reader.decode()?;
        let bytes = reader.take_n(suite.private_key_len())?;
        Ok(Self {
            suite,
            bytes: Box::from(&*bytes),
        })
    }
}

impl Drop for KemPrivateKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KemCiphertext {
    suite: KemSuite,
    bytes: Box<[u8]>,
}

impl KemCiphertext {
    pub fn new(suite: KemSuite, bytes: Box<[u8]>) -> Result<Self, Error> {
        if bytes.len() != suite.ciphertext_len() {
            return Err(Error::InvalidPayload);
        }
        Ok(Self { suite, bytes })
    }

    pub const fn suite(&self) -> KemSuite {
        self.suite
    }

    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_ref()
    }
}

impl Encode for KemCiphertext {
    fn encoded_len(&self) -> usize {
        self.suite.encoded_len() + self.bytes.len()
    }

    fn encode(&self, out: &mut Writer<impl Output>) {
        self.suite.encode(out);
        out.put_slice(&self.bytes);
    }
}

impl DecodeValue for KemCiphertext {
    fn decode_value<B: ByteSlice>(reader: &mut Reader<B>) -> Result<Self, ql_codec::Error> {
        let suite: KemSuite = reader.decode()?;
        let bytes = reader.take_n(suite.ciphertext_len())?;
        Ok(Self {
            suite,
            bytes: Box::from(&*bytes),
        })
    }
}

impl Drop for KemCiphertext {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.bytes);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct KemKeyPair {
    pub private: KemPrivateKey,
    pub public: KemPublicKey,
}

pub(crate) fn zeroize_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        unsafe { core::ptr::write_volatile(byte, 0) };
    }
    compiler_fence(Ordering::SeqCst);
}
