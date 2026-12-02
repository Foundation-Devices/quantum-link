use libcrux_aes::AesGcm256Key;
use libcrux_ml_kem::mlkem1024;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};

use crate::{
    combine_x25519_mlkem1024_shared_secret, pq::zeroize_bytes, Error, KemCiphertext, KemKeyPair,
    KemPrivateKey, KemPublicKey, KemSuite, Nonce, QlAead, QlCrypto, QlHash, QlIdentity, QlKem,
    QlRandom, SessionKey, ENCRYPTED_MESSAGE_AUTH_SIZE,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareCrypto;

#[derive(Debug, Default, Clone, Copy)]
pub struct NoopCrypto;

pub fn test_identities(crypto: &impl QlCrypto) -> (QlIdentity, QlIdentity) {
    (
        crate::generate_identity(crypto, "alice"),
        crate::generate_identity(crypto, "bob"),
    )
}

impl QlRandom for SoftwareCrypto {
    fn fill_random_bytes(&self, out: &mut [u8]) {
        getrandom::getrandom(out).unwrap();
    }
}

impl QlHash for SoftwareCrypto {
    fn sha256(&self, parts: &[&[u8]]) -> [u8; 32] {
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update(part);
        }
        hasher.finalize().into()
    }
}

impl QlAead for SoftwareCrypto {
    fn aes256_gcm_encrypt(
        &self,
        key: &SessionKey,
        nonce: &Nonce,
        aad: &[u8],
        buffer: &mut [u8],
    ) -> [u8; ENCRYPTED_MESSAGE_AUTH_SIZE] {
        let key: AesGcm256Key = (*key.as_bytes()).into();
        let plaintext = buffer.to_vec();
        let mut auth = [0u8; ENCRYPTED_MESSAGE_AUTH_SIZE];
        key.encrypt(
            buffer,
            (&mut auth).into(),
            (&nonce.0).into(),
            aad,
            &plaintext,
        )
        .unwrap();
        auth
    }

    fn aes256_gcm_decrypt(
        &self,
        key: &SessionKey,
        nonce: &Nonce,
        aad: &[u8],
        buffer: &mut [u8],
        auth_tag: &[u8; ENCRYPTED_MESSAGE_AUTH_SIZE],
    ) -> bool {
        let key: AesGcm256Key = (*key.as_bytes()).into();
        let ciphertext = buffer.to_vec();
        key.decrypt(buffer, (&nonce.0).into(), aad, &ciphertext, auth_tag.into())
            .is_ok()
    }
}

impl QlKem for SoftwareCrypto {
    fn kem_generate_keypair(&self, suite: KemSuite) -> KemKeyPair {
        match suite {
            KemSuite::X25519MlKem1024 => {
                let x25519_sk = X25519StaticSecret::from(random_array::<32>(self));
                let x25519_pk = X25519PublicKey::from(&x25519_sk);
                let mlkem_kp = mlkem1024::generate_key_pair(random_array(self));

                let mut public = Vec::with_capacity(suite.public_key_len());
                public.extend_from_slice(x25519_pk.as_bytes());
                public.extend_from_slice(mlkem_kp.pk());

                let mut private = Vec::with_capacity(suite.private_key_len());
                private.extend_from_slice(x25519_sk.as_bytes());
                private.extend_from_slice(mlkem_kp.sk());

                KemKeyPair {
                    private: KemPrivateKey::new(suite, private.into_boxed_slice()).unwrap(),
                    public: KemPublicKey::new(suite, public.into_boxed_slice()).unwrap(),
                }
            }
        }
    }

    fn kem_encapsulate(&self, public_key: &KemPublicKey) -> Result<(KemCiphertext, SessionKey), Error> {
        let suite = public_key.suite();
        match suite {
            KemSuite::X25519MlKem1024 => {
                let (x25519_pk_bytes, mlkem_pk_bytes) = public_key.as_bytes().split_at(32);
                let x25519_pk_arr: [u8; 32] = x25519_pk_bytes.try_into().unwrap();
                let x25519_pk = X25519PublicKey::from(x25519_pk_arr);

                let mlkem_pk_arr: &[u8; 1568] = mlkem_pk_bytes.try_into().unwrap();
                let mlkem_pk = mlkem_pk_arr.into();
                if !mlkem1024::validate_public_key(&mlkem_pk) {
                    return Err(Error::InvalidPayload);
                }

                let x25519_esk = X25519StaticSecret::from(random_array::<32>(self));
                let x25519_epk = X25519PublicKey::from(&x25519_esk);
                let x25519_ss = x25519_esk.diffie_hellman(&x25519_pk);
                if !x25519_ss.was_contributory() {
                    return Err(Error::InvalidPayload);
                }

                let (mlkem_ct, mut mlkem_ss) =
                    mlkem1024::encapsulate(&mlkem_pk, random_array(self));
                let mlkem_ct_arr = mlkem_ct.as_slice();

                let mut ciphertext = Vec::with_capacity(suite.ciphertext_len());
                ciphertext.extend_from_slice(x25519_epk.as_bytes());
                ciphertext.extend_from_slice(mlkem_ct_arr);

                let shared = combine_x25519_mlkem1024_shared_secret(
                    self,
                    &mlkem_ss,
                    x25519_ss.as_bytes(),
                    x25519_epk.as_bytes(),
                    mlkem_ct_arr,
                    x25519_pk.as_bytes(),
                    mlkem_pk_arr,
                );
                zeroize_bytes(&mut mlkem_ss);

                Ok((
                    KemCiphertext::new(suite, ciphertext.into_boxed_slice())?,
                    shared,
                ))
            }
        }
    }

    fn kem_decapsulate(
        &self,
        private_key: &KemPrivateKey,
        ciphertext: &KemCiphertext,
    ) -> Result<SessionKey, Error> {
        let suite = private_key.suite();
        if ciphertext.suite() != suite {
            return Err(Error::InvalidKemSuite);
        }
        match suite {
            KemSuite::X25519MlKem1024 => {
                let (x25519_sk_bytes, mlkem_sk_bytes) = private_key.as_bytes().split_at(32);
                let mut x25519_sk_arr: [u8; 32] = x25519_sk_bytes.try_into().unwrap();
                let x25519_sk = X25519StaticSecret::from(x25519_sk_arr);
                zeroize_bytes(&mut x25519_sk_arr);
                let x25519_pk = X25519PublicKey::from(&x25519_sk);

                let (x25519_ct_bytes, mlkem_ct_bytes) = ciphertext.as_bytes().split_at(32);
                let x25519_ct_arr: [u8; 32] = x25519_ct_bytes.try_into().unwrap();
                let x25519_epk = X25519PublicKey::from(x25519_ct_arr);
                let x25519_ss = x25519_sk.diffie_hellman(&x25519_epk);
                if !x25519_ss.was_contributory() {
                    return Err(Error::DecryptFailed);
                }

                let mlkem_sk_arr: &[u8; 3168] = mlkem_sk_bytes.try_into().unwrap();
                let mlkem_pk_arr: &[u8; 1568] = mlkem_sk_bytes[1536..1536 + 1568].try_into().unwrap();
                let mlkem_ct_arr: &[u8; 1568] = mlkem_ct_bytes.try_into().unwrap();
                let mlkem_sk = mlkem_sk_arr.into();
                let mlkem_ct = mlkem_ct_arr.into();
                let mut mlkem_ss = mlkem1024::decapsulate(&mlkem_sk, &mlkem_ct);

                let shared = combine_x25519_mlkem1024_shared_secret(
                    self,
                    &mlkem_ss,
                    x25519_ss.as_bytes(),
                    x25519_epk.as_bytes(),
                    mlkem_ct_arr,
                    x25519_pk.as_bytes(),
                    mlkem_pk_arr,
                );
                zeroize_bytes(&mut mlkem_ss);

                Ok(shared)
            }
        }
    }
}

impl QlRandom for NoopCrypto {
    fn fill_random_bytes(&self, out: &mut [u8]) {
        out.fill(0);
    }
}

impl QlHash for NoopCrypto {
    fn sha256(&self, _parts: &[&[u8]]) -> [u8; 32] {
        [0; 32]
    }
}

impl QlAead for NoopCrypto {
    fn aes256_gcm_encrypt(
        &self,
        _key: &SessionKey,
        _nonce: &Nonce,
        _aad: &[u8],
        _buffer: &mut [u8],
    ) -> [u8; ENCRYPTED_MESSAGE_AUTH_SIZE] {
        [0; ENCRYPTED_MESSAGE_AUTH_SIZE]
    }

    fn aes256_gcm_decrypt(
        &self,
        _key: &SessionKey,
        _nonce: &Nonce,
        _aad: &[u8],
        _buffer: &mut [u8],
        _auth_tag: &[u8; ENCRYPTED_MESSAGE_AUTH_SIZE],
    ) -> bool {
        false
    }
}

impl QlKem for NoopCrypto {
    fn kem_generate_keypair(&self, suite: KemSuite) -> KemKeyPair {
        KemKeyPair {
            private: KemPrivateKey::new(suite, vec![0; suite.private_key_len()].into_boxed_slice())
                .unwrap(),
            public: KemPublicKey::new(suite, vec![0; suite.public_key_len()].into_boxed_slice())
                .unwrap(),
        }
    }

    fn kem_encapsulate(&self, public_key: &KemPublicKey) -> Result<(KemCiphertext, SessionKey), Error> {
        let suite = public_key.suite();
        Ok((
            KemCiphertext::new(suite, vec![0; suite.ciphertext_len()].into_boxed_slice())?,
            SessionKey([0; SessionKey::SIZE]),
        ))
    }

    fn kem_decapsulate(
        &self,
        private_key: &KemPrivateKey,
        ciphertext: &KemCiphertext,
    ) -> Result<SessionKey, Error> {
        if private_key.suite() != ciphertext.suite() {
            return Err(Error::InvalidKemSuite);
        }
        Ok(SessionKey([0; SessionKey::SIZE]))
    }
}

fn random_array<const L: usize>(crypto: &impl QlRandom) -> [u8; L] {
    let mut out = [0u8; L];
    crypto.fill_random_bytes(&mut out);
    out
}
