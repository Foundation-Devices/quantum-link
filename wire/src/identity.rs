use ql_common::QID;

use crate::{
    derive_qid, Error, KemKeyPair, KemPrivateKey, KemPublicKey, KemSuite, QlCrypto, QlHash, QlKem,
};

#[derive(Debug, Clone, PartialEq, Eq, ql_codec::Codec)]
pub struct PeerBundle {
    pub version: u16,
    pub qid: QID,
    pub capabilities: u32,
    pub public_key: KemPublicKey,
    pub name: String,
}

impl PeerBundle {
    pub const VERSION: u16 = 1;

    pub fn validate(&self, crypto: &impl QlHash) -> Result<(), Error> {
        if self.version != Self::VERSION || self.qid != derive_qid(crypto, &self.public_key) {
            return Err(Error::InvalidRemoteBundle);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, ql_codec::Codec)]
pub struct QlIdentity {
    pub qid: QID,
    pub private_key: KemPrivateKey,
    pub public_key: KemPublicKey,
    pub capabilities: u32,
    pub name: String,
}

impl QlIdentity {
    pub fn new(
        crypto: &impl QlHash,
        private_key: KemPrivateKey,
        public_key: KemPublicKey,
        name: impl Into<String>,
    ) -> Self {
        let qid = derive_qid(crypto, &public_key);
        Self {
            qid,
            private_key,
            public_key,
            capabilities: 0,
            name: name.into(),
        }
    }

    pub fn from_private_key(
        crypto: &(impl QlHash + QlKem),
        private_key: KemPrivateKey,
        name: impl Into<String>,
    ) -> Result<Self, Error> {
        let public_key = crypto.kem_public_key(&private_key)?;
        Ok(Self::new(crypto, private_key, public_key, name))
    }

    pub fn bundle(&self) -> PeerBundle {
        PeerBundle {
            version: PeerBundle::VERSION,
            qid: self.qid,
            capabilities: self.capabilities,
            public_key: self.public_key.clone(),
            name: self.name.clone(),
        }
    }
}

pub fn generate_identity(crypto: &impl QlCrypto, name: impl Into<String>) -> QlIdentity {
    let KemKeyPair { private, public } = crypto.kem_generate_keypair(KemSuite::DEFAULT);
    QlIdentity::new(crypto, private, public, name)
}
