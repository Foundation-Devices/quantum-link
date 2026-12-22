use std::{
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering},
        Arc,
    },
    task::Waker,
};

use ql_common::{ResetCode, StreamId};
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

    pub fn wake_driver(&mut self) -> Option<Waker> {
        self.dirty = true;
        self.waker.take()
    }
}

pub struct HalfTerminal {
    tag: AtomicU8,
    code: AtomicU64,
}

impl HalfTerminal {
    const OPEN: u8 = 0;
    const FINISHED: u8 = 1;
    const NO_SESSION: u8 = 2;
    const RESET_LOCAL: u8 = 3;
    const RESET_PEER: u8 = 4;

    pub fn new() -> Self {
        Self {
            tag: AtomicU8::new(Self::OPEN),
            code: AtomicU64::new(0),
        }
    }

    pub fn set_finished(&self) {
        let _ = self.tag.compare_exchange(
            Self::OPEN,
            Self::FINISHED,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }

    pub fn set_no_session(&self) {
        let _ = self.tag.compare_exchange(
            Self::OPEN,
            Self::NO_SESSION,
            Ordering::Release,
            Ordering::Relaxed,
        );
    }

    pub fn set_reset(&self, code: ResetCode, origin: ResetOrigin) {
        let next = match origin {
            ResetOrigin::Local => Self::RESET_LOCAL,
            ResetOrigin::Peer => Self::RESET_PEER,
        };
        if self.tag.load(Ordering::Relaxed) == Self::OPEN {
            self.code.store(code.0, Ordering::Relaxed);
            let _ = self
                .tag
                .compare_exchange(Self::OPEN, next, Ordering::Release, Ordering::Relaxed);
        }
    }

    pub fn load(&self) -> Option<Result<(), QlStreamError>> {
        match self.tag.load(Ordering::Acquire) {
            Self::OPEN => None,
            Self::FINISHED => Some(Ok(())),
            Self::NO_SESSION => Some(Err(QlStreamError::NoSession)),
            Self::RESET_LOCAL => Some(Err(QlStreamError::StreamReset {
                code: ResetCode(self.code.load(Ordering::Relaxed)),
                origin: ResetOrigin::Local,
            })),
            Self::RESET_PEER => Some(Err(QlStreamError::StreamReset {
                code: ResetCode(self.code.load(Ordering::Relaxed)),
                origin: ResetOrigin::Peer,
            })),
            _ => unreachable!(),
        }
    }
}

#[derive(Default)]
pub struct DriverStreamIo {
    pub reader_waker: Option<Waker>,
    pub writer_waker: Option<Waker>,
    reader_terminal: Option<Arc<HalfTerminal>>,
    writer_terminal: Option<Arc<HalfTerminal>>,
}

impl DriverStreamIo {
    pub fn initialize(
        &mut self,
        reader_terminal: Arc<HalfTerminal>,
        writer_terminal: Arc<HalfTerminal>,
        mut stream: StreamIo<'_>,
    ) {
        match stream.writer() {
            WriterState::Open(_) => {}
            WriterState::Finished => writer_terminal.set_finished(),
            WriterState::Reset(code) => writer_terminal.set_reset(code, ResetOrigin::Peer),
        }
        match stream.reader() {
            ReaderState::Open | ReaderState::Readable(_) | ReaderState::Final(_) => {}
            ReaderState::Finished => reader_terminal.set_finished(),
            ReaderState::Reset(code) => reader_terminal.set_reset(code, ResetOrigin::Peer),
        }
        self.reader_terminal = Some(reader_terminal);
        self.writer_terminal = Some(writer_terminal);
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
            if let Some(terminal) = &self.reader_terminal {
                terminal.set_finished();
            }
        }
        if let Some(waker) = self.reader_waker.take() {
            waker.wake();
        }
    }

    fn on_outbound_finished(&mut self, _stream_id: StreamId) {
        if let Some(terminal) = &self.writer_terminal {
            terminal.set_finished();
        }
        if let Some(waker) = self.writer_waker.take() {
            waker.wake();
        }
    }

    fn on_reset(&mut self, reset: StreamResetEvent) {
        log::info!("stream reset: {reset:?}");
        if reset.target.reader() {
            if let Some(terminal) = &self.reader_terminal {
                terminal.set_reset(reset.code, reset.origin);
            }
            if let Some(waker) = self.reader_waker.take() {
                waker.wake();
            }
        }
        if reset.target.writer() {
            if let Some(terminal) = &self.writer_terminal {
                terminal.set_reset(reset.code, reset.origin);
            }
            if let Some(waker) = self.writer_waker.take() {
                waker.wake();
            }
        }
    }
}

impl Drop for DriverStreamIo {
    fn drop(&mut self) {
        if let Some(terminal) = &self.reader_terminal {
            terminal.set_no_session();
        }
        if let Some(terminal) = &self.writer_terminal {
            terminal.set_no_session();
        }
        if let Some(waker) = self.reader_waker.take() {
            waker.wake();
        }
        if let Some(waker) = self.writer_waker.take() {
            waker.wake();
        }
    }
}
