//! async driver for QuantumLink sessions and streams
//!
//! [`QlPlatform`] supplies transport IO, timers, crypto, and peer persistence
//! [`Runtime`] drives the protocol state machine while [`RuntimeHandle`] lets
//! callers connect peers and open streams

pub use ql_fsm::{NoSessionError, OpenStreamError, PairingInvite, StreamOptions};

pub use self::{
    error::{QlStreamError, ResetOrigin},
    handle::*,
    platform::*,
};

pub(crate) mod driver;
mod error;
pub mod handle;
pub(crate) mod io;
pub mod log;
pub mod platform;
#[cfg(feature = "rpc")]
pub mod rpc;

#[cfg(test)]
mod tests;

use std::sync::{Arc, Mutex};

use ql_fsm::{QlFsm, QlFsmConfig};
use ql_wire::QlIdentity;

use self::driver::{DriverCore, DriverStreamIo};

#[derive(Debug, Clone, Copy)]
pub struct RuntimeConfig {
    pub fsm: QlFsmConfig,
    pub max_concurrent_message_writes: usize,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            fsm: QlFsmConfig::default(),
            max_concurrent_message_writes: 4,
        }
    }
}

pub struct Runtime<P> {
    platform: P,
    config: RuntimeConfig,
    shared: Arc<Mutex<DriverCore>>,
}

pub fn new_runtime<P>(
    identity: QlIdentity,
    platform: P,
    config: RuntimeConfig,
) -> (Runtime<P>, RuntimeHandle)
where
    P: QlPlatform,
{
    let fsm = QlFsm::<DriverStreamIo>::new(config.fsm, identity, platform.now());
    let shared = Arc::new(Mutex::new(DriverCore::new(fsm)));
    let handle = RuntimeHandle::new(shared.clone());
    (
        Runtime {
            platform,
            config,
            shared,
        },
        handle,
    )
}
