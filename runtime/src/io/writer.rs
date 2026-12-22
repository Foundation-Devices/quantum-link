use std::{
    future::{poll_fn, Future},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::Bytes;
use ql_common::{ResetCode, StreamId};
use ql_fsm::{StreamResetTarget, WriterState};

use crate::{
    driver::{DriverCore, StreamTerminal},
    log, QlStreamError, ResetOrigin,
};

pub struct StreamWriter {
    stream_id: StreamId,
    shared: Arc<Mutex<DriverCore>>,
    terminal: Arc<StreamTerminal>,
    open: bool,
}

pub struct StreamWriterFinish {
    writer: StreamWriter,
}

impl std::fmt::Debug for StreamWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamWriter")
            .field("stream_id", &self.stream_id)
            .field("closed", &!self.open)
            .finish_non_exhaustive()
    }
}

impl StreamWriter {
    pub(crate) fn new(
        stream_id: StreamId,
        shared: Arc<Mutex<DriverCore>>,
        terminal: Arc<StreamTerminal>,
    ) -> Self {
        Self {
            stream_id,
            shared,
            terminal,
            open: true,
        }
    }

    pub fn poll_write(
        &mut self,
        bytes: &mut Bytes,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), QlStreamError>> {
        if !self.open {
            return self.poll_terminal(cx);
        }

        if bytes.is_empty() {
            return Poll::Ready(Ok(()));
        }

        let (poll, driver_waker) = {
            let mut core = self.shared.lock().unwrap();
            let mut wake_driver = false;
            let poll = match core.fsm.stream(self.stream_id) {
                Ok(mut stream) => {
                    let (meta, mut io) = stream.split_mut();
                    match io.writer() {
                        WriterState::Open(mut writer) => {
                            let wrote = if writer.capacity() > 0 {
                                writer.write(bytes)
                            } else {
                                0
                            };
                            if bytes.is_empty() {
                                log::trace!(
                                    "byte writer accepted chunk: stream_id={}",
                                    self.stream_id
                                );
                                wake_driver = true;
                                Poll::Ready(Ok(()))
                            } else {
                                meta.writer_waker = Some(cx.waker().clone());
                                wake_driver = wrote > 0;
                                Poll::Pending
                            }
                        }
                        WriterState::Finished => {
                            self.open = false;
                            meta.writer_waker = Some(cx.waker().clone());
                            Poll::Pending
                        }
                        WriterState::Reset(code) => {
                            self.open = false;
                            let result = self.terminal.writer.get().cloned().unwrap_or(Err(
                                QlStreamError::StreamReset {
                                    code,
                                    origin: ResetOrigin::Peer,
                                },
                            ));
                            Poll::Ready(result)
                        }
                    }
                }
                Err(_) => {
                    self.open = false;
                    let result = self
                        .terminal
                        .writer
                        .get()
                        .cloned()
                        .unwrap_or(Err(QlStreamError::NoSession));
                    Poll::Ready(result)
                }
            };
            let driver_waker = if wake_driver {
                core.wake_driver()
            } else {
                None
            };
            (poll, driver_waker)
        };

        if let Some(waker) = driver_waker {
            waker.wake();
        }
        poll
    }

    pub async fn write(&mut self, bytes: Bytes) -> Result<(), QlStreamError> {
        let mut bytes = bytes;
        poll_fn(|cx| self.poll_write(&mut bytes, cx)).await
    }

    pub fn finish(mut self) -> StreamWriterFinish {
        if self.open {
            log::debug!("byte writer finish: stream_id={}", self.stream_id);
            self.open = false;
            let driver_waker = {
                let mut core = self.shared.lock().unwrap();
                if let Ok(mut stream) = core.fsm.stream(self.stream_id) {
                    if let WriterState::Open(writer) = stream.io().writer() {
                        writer.finish();
                    }
                }
                core.wake_driver()
            };
            if let Some(waker) = driver_waker {
                waker.wake();
            }
        }
        StreamWriterFinish { writer: self }
    }

    pub fn reset(&mut self, code: ResetCode) {
        if !self.open {
            return;
        }
        self.open = false;
        log::debug!(
            "byte writer reset: stream_id={:?} code={:?}",
            self.stream_id,
            code
        );
        let _ = self.terminal.writer.set(Err(QlStreamError::StreamReset {
            code,
            origin: ResetOrigin::Local,
        }));
        let driver_waker = {
            let Ok(mut core) = self.shared.lock() else {
                return;
            };
            if let Ok(mut stream) = core.fsm.stream(self.stream_id) {
                stream.reset(StreamResetTarget::Writer, code);
            }
            core.wake_driver()
        };
        if let Some(waker) = driver_waker {
            waker.wake();
        }
    }

    fn poll_terminal(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), QlStreamError>> {
        if let Some(result) = self.terminal.writer.get().cloned() {
            return Poll::Ready(result);
        }

        let mut core = self.shared.lock().unwrap();
        if let Some(result) = self.terminal.writer.get().cloned() {
            return Poll::Ready(result);
        }

        match core.fsm.stream(self.stream_id) {
            Ok(mut stream) => {
                let (meta, mut io) = stream.split_mut();
                match io.writer() {
                    WriterState::Open(_) | WriterState::Finished => {
                        meta.writer_waker = Some(cx.waker().clone());
                        Poll::Pending
                    }
                    WriterState::Reset(code) => {
                        let result = self.terminal.writer.get().cloned().unwrap_or(Err(
                            QlStreamError::StreamReset {
                                code,
                                origin: ResetOrigin::Peer,
                            },
                        ));
                        Poll::Ready(result)
                    }
                }
            }
            Err(_) => Poll::Ready(
                self.terminal
                    .writer
                    .get()
                    .cloned()
                    .unwrap_or(Err(QlStreamError::NoSession)),
            ),
        }
    }
}

impl Future for StreamWriterFinish {
    type Output = Result<(), QlStreamError>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.writer.poll_terminal(cx)
    }
}

impl Drop for StreamWriter {
    fn drop(&mut self) {
        self.reset(ResetCode::DROPPED);
    }
}
