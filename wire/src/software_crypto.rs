use libcrux_aes::AesGcm256Key;
use libcrux_ml_kem::mlkem1024;
use p521::{
    ecdh::EphemeralSecret as P521EphemeralSecret,
    elliptic_curve::{sec1::ToSec1Point, Generate},
    PublicKey as P521PublicKey, SecretKey as P521SecretKey,
};
use ql_codec::{Decode, Encode, Ref};
use sha2::{Digest, Sha256};

use crate::{
    combine_p521_mlkem1024_shared_secret, pq::zeroize_bytes, Error, KemCiphertext, KemKeyPair,
    KemPrivateKey, KemPublicKey, KemSuite, Nonce, P521MlKem1024Ciphertext,
    P521MlKem1024CiphertextRef, P521MlKem1024PrivateKey, P521MlKem1024PrivateKeyRef,
    P521MlKem1024PublicKey, P521MlKem1024PublicKeyRef, QlAead, QlHash, QlKem, QlRandom, SessionKey,
    ENCRYPTED_MESSAGE_AUTH_SIZE, ML_KEM_1024_SEED_SIZE,
};

#[derive(Debug, Default, Clone, Copy)]
pub struct SoftwareCrypto;

impl QlRandom for SoftwareCrypto {
    fn fill_random_bytes(&self, out: &mut [u8]) {
        getrandom::fill(out).unwrap();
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
            KemSuite::P521MlKem1024 => {
                let p521_sk = P521SecretKey::generate();
                let p521_pk = p521_sk.public_key().to_sec1_point(false);
                let mut mlkem_seed: [u8; ML_KEM_1024_SEED_SIZE] = random_array(self);
                let (mut mlkem_sk, mlkem_pk) =
                    mlkem1024::generate_key_pair(mlkem_seed).into_parts();
                zeroize_bytes(&mut mlkem_sk[0..]);

                let public = P521MlKem1024PublicKeyRef {
                    p521: Ref::new(p521_pk.as_bytes()).unwrap(),
                    mlkem: Ref::new(mlkem_pk.as_slice().as_slice()).unwrap(),
                }
                .encode_vec()
                .into_boxed_slice();

                let mut p521_sk_bytes = p521_sk.to_bytes();
                let private = P521MlKem1024PrivateKeyRef {
                    p521: Ref::new(p521_sk_bytes.as_slice()).unwrap(),
                    mlkem: Ref::new(&mlkem_seed[..]).unwrap(),
                }
                .encode_vec()
                .into_boxed_slice();
                zeroize_bytes(&mut p521_sk_bytes[..]);
                zeroize_bytes(&mut mlkem_seed);

                KemKeyPair {
                    private: KemPrivateKey::new(suite, private).unwrap(),
                    public: KemPublicKey::new(suite, public).unwrap(),
                }
            }
        }
    }

    fn kem_public_key(&self, private_key: &KemPrivateKey) -> Result<KemPublicKey, Error> {
        let suite = private_key.suite();
        match suite {
            KemSuite::P521MlKem1024 => {
                let sk = P521MlKem1024PrivateKey::decode_bytes_ref(private_key.as_bytes())
                    .map_err(|_| Error::InvalidPayload)?;
                let p521_sk =
                    P521SecretKey::from_slice(&*sk.p521).map_err(|_| Error::InvalidPayload)?;
                let p521_pk = p521_sk.public_key().to_sec1_point(false);
                let (mut mlkem_sk, mlkem_pk) = mlkem1024::generate_key_pair(*sk.mlkem).into_parts();
                zeroize_bytes(&mut mlkem_sk[0..]);

                let public = P521MlKem1024PublicKeyRef {
                    p521: Ref::new(p521_pk.as_bytes()).unwrap(),
                    mlkem: Ref::new(mlkem_pk.as_slice().as_slice()).unwrap(),
                }
                .encode_vec()
                .into_boxed_slice();

                KemPublicKey::new(suite, public)
            }
        }
    }

    fn kem_encapsulate(
        &self,
        public_key: &KemPublicKey,
    ) -> Result<(KemCiphertext, SessionKey), Error> {
        let suite = public_key.suite();
        match suite {
            KemSuite::P521MlKem1024 => {
                let pk = P521MlKem1024PublicKey::decode_bytes_ref(public_key.as_bytes())
                    .map_err(|_| Error::InvalidPayload)?;
                let p521_pk =
                    P521PublicKey::from_sec1_bytes(&*pk.p521).map_err(|_| Error::InvalidPayload)?;

                let mlkem_pk = mlkem1024::MlKem1024PublicKey::from(&*pk.mlkem);
                if !mlkem1024::validate_public_key(&mlkem_pk) {
                    return Err(Error::InvalidPayload);
                }

                let p521_esk = P521EphemeralSecret::generate();
                let p521_epk = p521_esk.public_key().to_sec1_point(false);
                let p521_epk_ref = Ref::new(p521_epk.as_bytes()).unwrap();
                let p521_ss = p521_esk.diffie_hellman(&p521_pk);

                let (mlkem_ct, mut mlkem_ss) =
                    mlkem1024::encapsulate(&mlkem_pk, random_array(self));
                let mlkem_ct_ref = Ref::new(mlkem_ct.as_slice().as_slice()).unwrap();

                let ct = P521MlKem1024CiphertextRef {
                    p521: p521_epk_ref,
                    mlkem: mlkem_ct_ref,
                };
                let shared = combine_p521_mlkem1024_shared_secret(
                    self,
                    &mlkem_ss,
                    p521_ss.raw_secret_bytes().as_ref(),
                    &ct,
                    &pk,
                );
                zeroize_bytes(&mut mlkem_ss);

                let ciphertext = ct.encode_vec().into_boxed_slice();

                Ok((KemCiphertext::new(suite, ciphertext)?, shared))
            }
        }
    }

    fn kem_decapsulate(
        &self,
        private_key: &KemPrivateKey,
        public_key: &KemPublicKey,
        ciphertext: &KemCiphertext,
    ) -> Result<SessionKey, Error> {
        let suite = private_key.suite();
        if public_key.suite() != suite || ciphertext.suite() != suite {
            return Err(Error::InvalidKemSuite);
        }
        match suite {
            KemSuite::P521MlKem1024 => {
                let sk = P521MlKem1024PrivateKey::decode_bytes_ref(private_key.as_bytes())
                    .map_err(|_| Error::DecryptFailed)?;
                let pk = P521MlKem1024PublicKey::decode_bytes_ref(public_key.as_bytes())
                    .map_err(|_| Error::DecryptFailed)?;
                let ct = P521MlKem1024Ciphertext::decode_bytes_ref(ciphertext.as_bytes())
                    .map_err(|_| Error::DecryptFailed)?;

                let p521_sk =
                    P521SecretKey::from_slice(&*sk.p521).map_err(|_| Error::DecryptFailed)?;
                let p521_epk =
                    P521PublicKey::from_sec1_bytes(&*ct.p521).map_err(|_| Error::DecryptFailed)?;
                let p521_ss = p521_sk.diffie_hellman(&p521_epk);

                let (mut mlkem_sk, _) = mlkem1024::generate_key_pair(*sk.mlkem).into_parts();
                let mlkem_ct = mlkem1024::MlKem1024Ciphertext::from(&*ct.mlkem);
                let mut mlkem_ss = mlkem1024::decapsulate(&mlkem_sk, &mlkem_ct);
                zeroize_bytes(&mut mlkem_sk[0..]);

                let shared = combine_p521_mlkem1024_shared_secret(
                    self,
                    &mlkem_ss,
                    p521_ss.raw_secret_bytes().as_ref(),
                    &ct,
                    &pk,
                );
                zeroize_bytes(&mut mlkem_ss);

                Ok(shared)
            }
        }
    }
}

fn random_array<const L: usize>(crypto: &impl QlRandom) -> [u8; L] {
    let mut out = [0u8; L];
    crypto.fill_random_bytes(&mut out);
    out
}
