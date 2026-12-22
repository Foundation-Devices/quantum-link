use std::sync::{Arc, Mutex};

use ql_fsm::{OpenStreamError, PairingInvite, StreamOptions};
use ql_wire::{PairingToken, PeerBundle, SessionCloseCode};

use crate::driver::DriverCore;
use crate::io;
pub use crate::io::{StreamReader, StreamWriter, StreamWriterFinish};
use crate::log;

#[derive(Debug)]
pub struct QlStream {
    pub writer: StreamWriter,
    pub reader: StreamReader,
}

#[derive(Clone)]
pub struct RuntimeHandle {
    inner: Arc<Inner>,
}

impl RuntimeHandle {
    /// binds the remote peer
    pub fn bind_peer(&self, peer: PeerBundle) {
        self.with_core(|core| {
            log::info!("binding peer");
            core.fsm.bind_peer(peer);
        });
    }

    /// starts an IK handshake with the bound peer
    pub fn connect(&self) {
        self.with_core(|core| {
            core.pending_connect = true;
        });
    }

    /// arms acceptance of inbound xx pairings for a single token
    pub fn arm_pairing(&self, token: PairingToken) {
        self.with_core(|core| {
            log::info!("arming inbound pairing");
            core.fsm.arm_pairing(token);
        });
    }

    /// disarms inbound xx pairing
    pub fn disarm_pairing(&self) {
        self.with_core(|core| {
            log::info!("disarming inbound pairing");
            core.fsm.disarm_pairing();
        });
    }

    /// starts an outbound xx handshake using an out-of-band pairing invite
    pub fn start_pairing(&self, invite: PairingInvite) {
        self.with_core(|core| {
            core.pending_start_pairing = Some(invite);
        });
    }

    /// closes the current encrypted session
    pub fn close_session(&self, code: SessionCloseCode) {
        self.with_core(|core| {
            core.pending_connect = false;
            core.pending_close = Some(code);
        });
    }

    /// forgets the currently bound peer and initiates session unpairing if connected
    pub fn unpair(&self) {
        self.with_core(|core| {
            core.pending_connect = false;
            core.pending_start_pairing = None;
            core.pending_unpair = true;
        });
    }

    /// opens a new stream on the active encrypted session
    ///
    /// the header must leave room in the record budget for framing and one payload byte
    pub async fn open_stream(
        &self,
        header: Box<[u8]>,
        options: StreamOptions,
    ) -> Result<QlStream, OpenStreamError> {
        let shared = self.inner.shared.clone();
        let (result, driver_waker) = {
            let mut core = self.inner.shared.lock().unwrap();
            log::info!("open stream requested");
            match core.fsm.open_stream(header, options) {
                Ok(mut stream) => {
                    let (metadata, stream_io) = stream.split_mut();
                    let stream_id = stream_io.stream_id();
                    log::info!("open stream allocated: stream_id={stream_id}");
                    let (reader, writer, reader_terminal, writer_terminal) =
                        io::new_stream(stream_id, shared);
                    metadata.initialize(reader_terminal, writer_terminal, stream_io);
                    (Ok(QlStream { writer, reader }), core.wake_driver())
                }
                Err(error) => {
                    log::warn!("open stream failed");
                    (Err(error), None)
                }
            }
        };

        if let Some(waker) = driver_waker {
            waker.wake();
        }
        result
    }

    #[cfg(feature = "rpc")]
    pub fn rpc(&self) -> crate::rpc::RpcHandle {
        crate::rpc::RpcHandle::new(self.clone())
    }
}

impl RuntimeHandle {
    pub(crate) fn new(shared: Arc<Mutex<DriverCore>>) -> Self {
        Self {
            inner: Arc::new(Inner { shared }),
        }
    }

    fn with_core(&self, f: impl FnOnce(&mut DriverCore)) {
        let waker = {
            let mut core = self.inner.shared.lock().unwrap();
            f(&mut core);
            core.wake_driver()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

struct Inner {
    shared: Arc<Mutex<DriverCore>>,
}

impl Drop for Inner {
    fn drop(&mut self) {
        let waker = {
            let mut core = self.shared.lock().unwrap();
            core.closed = true;
            core.wake_driver()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}
