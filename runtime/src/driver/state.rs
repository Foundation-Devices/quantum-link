use std::{
    sync::{Arc, OnceLock},
    task::Waker,
};

use ql_common::StreamId;
use ql_fsm::{
    PairingInvite, QlFsm, ReaderState, StreamIo, StreamMeta, StreamResetEvent, WriterState,
};
use ql_wire::{PairingToken, PeerBundle, SessionCloseCode};

use crate::{log, QlStreamError, ResetOrigin};

pub struct DriverCore {
    pub fsm: QlFsm<DriverStreamIo>,
    pub waker: Option<Waker>,
    pub dirty: bool,
    pub control: PendingControl,
    pub closed: bool,
}

#[derive(Default)]
pub struct PendingControl {
    pub close_session: Option<SessionCloseCode>,
    pub unpair: bool,
    pub bind_peer: Option<PeerBundle>,
    pub pairing: Option<Option<PairingToken>>,
    pub action: Option<ConnectAction>,
}

pub enum ConnectAction {
    Ik,
    Xx(PairingInvite),
}

impl DriverCore {
    pub fn new(fsm: QlFsm<DriverStreamIo>) -> Self {
        Self {
            fsm,
            waker: None,
            dirty: false,
            control: PendingControl::default(),
            closed: false,
        }
    }

    pub fn wake_driver(&mut self) {
        self.dirty = true;
        if let Some(waker) = self.waker.take() {
            waker.wake();
        }
    }
}

pub fn update_waker(slot: &mut Option<Waker>, waker: &Waker) {
    match slot {
        Some(existing) if existing.will_wake(waker) => {}
        Some(existing) => existing.clone_from(waker),
        None => *slot = Some(waker.clone()),
    }
}

#[derive(Default)]
pub struct StreamTerminal {
    pub reader: OnceLock<Result<(), QlStreamError>>,
    pub writer: OnceLock<Result<(), QlStreamError>>,
}

#[derive(Default)]
pub struct DriverStreamIo {
    pub reader_waker: Option<Waker>,
    pub writer_waker: Option<Waker>,
    terminal: Option<Arc<StreamTerminal>>,
}

impl DriverStreamIo {
    pub fn initialize(&mut self, terminal: Arc<StreamTerminal>, mut stream: StreamIo<'_>) {
        if let WriterState::Reset(code) = stream.writer() {
            let _ = terminal.writer.set(Err(QlStreamError::StreamReset {
                code,
                origin: ResetOrigin::Peer,
            }));
        }
        match stream.reader() {
            ReaderState::Open | ReaderState::Readable(_) | ReaderState::Final(_) => {}
            ReaderState::Finished => {
                let _ = terminal.reader.set(Ok(()));
            }
            ReaderState::Reset(code) => {
                let _ = terminal.reader.set(Err(QlStreamError::StreamReset {
                    code,
                    origin: ResetOrigin::Peer,
                }));
            }
        }
        self.terminal = Some(terminal);
    }
}

impl StreamMeta for DriverStreamIo {
    fn on_readable(&mut self, _stream: StreamIo<'_>) {
        if let Some(waker) = self.reader_waker.take() {
            waker.wake();
        }
    }

    fn on_writable(&mut self, _stream: StreamIo<'_>) {
        if let Some(waker) = self.writer_waker.take() {
            waker.wake();
        }
    }

    fn on_inbound_finished(&mut self, mut stream: StreamIo<'_>) {
        if let ReaderState::Finished = stream.reader() {
            if let Some(terminal) = &self.terminal {
                let _ = terminal.reader.set(Ok(()));
            }
        }
        if let Some(waker) = self.reader_waker.take() {
            waker.wake();
        }
    }

    fn on_outbound_finished(&mut self, _stream_id: StreamId) {
        if let Some(terminal) = &self.terminal {
            let _ = terminal.writer.set(Ok(()));
        }
        if let Some(waker) = self.writer_waker.take() {
            waker.wake();
        }
    }

    fn on_reset(&mut self, reset: StreamResetEvent) {
        log::info!("stream reset: {reset:?}");
        if reset.target.reader() {
            if let Some(terminal) = &self.terminal {
                let _ = terminal.reader.set(Err(QlStreamError::StreamReset {
                    code: reset.code,
                    origin: reset.origin,
                }));
            }
            if let Some(waker) = self.reader_waker.take() {
                waker.wake();
            }
        }
        if reset.target.writer() {
            if let Some(terminal) = &self.terminal {
                let _ = terminal.writer.set(Err(QlStreamError::StreamReset {
                    code: reset.code,
                    origin: reset.origin,
                }));
            }
            if let Some(waker) = self.writer_waker.take() {
                waker.wake();
            }
        }
    }
}

impl Drop for DriverStreamIo {
    fn drop(&mut self) {
        if let Some(terminal) = &self.terminal {
            let _ = terminal.reader.set(Err(QlStreamError::NoSession));
            let _ = terminal.writer.set(Err(QlStreamError::NoSession));
        }
        if let Some(waker) = self.reader_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.writer_waker.take() {
            waker.wake();
        }
    }
}
