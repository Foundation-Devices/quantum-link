use std::{
    future::poll_fn,
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use bytes::Bytes;
use ql_common::{ResetCode, StreamId};
use ql_fsm::{ReaderState, StreamResetTarget};

use crate::{
    driver::{DriverCore, HalfTerminal},
    log, QlStreamError, ResetOrigin,
};

pub struct StreamReader {
    stream_id: StreamId,
    shared: Arc<Mutex<DriverCore>>,
    terminal: Arc<HalfTerminal>,
    delivered: bool,
}

impl std::fmt::Debug for StreamReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StreamReader")
            .field("stream_id", &self.stream_id)
            .field("terminal", &self.delivered)
            .finish_non_exhaustive()
    }
}

impl StreamReader {
    pub(crate) fn new(
        stream_id: StreamId,
        shared: Arc<Mutex<DriverCore>>,
        terminal: Arc<HalfTerminal>,
    ) -> Self {
        Self {
            stream_id,
            shared,
            terminal,
            delivered: false,
        }
    }

    pub fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<Bytes, QlStreamError>> {
        if self.delivered {
            return Poll::Ready(Ok(Bytes::new()));
        }

        let (poll, driver_waker) = {
            let mut core = self.shared.lock().unwrap();
            let mut wake_driver = false;
            let poll = match core.fsm.stream(self.stream_id) {
                Ok(mut stream) => {
                    let (meta, mut io) = stream.split_mut();
                    match io.reader() {
                        ReaderState::Open => {
                            meta.reader_waker = Some(cx.waker().clone());
                            Poll::Pending
                        }
                        ReaderState::Readable(mut reader) => {
                            let chunk = reader.read().find(|c| !c.is_empty());
                            if let Some(chunk) = chunk {
                                log::trace!(
                                    "byte reader received chunk: stream_id={} len={}",
                                    self.stream_id,
                                    chunk.len()
                                );
                                reader.commit_read(chunk.len()).unwrap();
                                wake_driver = true;
                                Poll::Ready(Ok(chunk))
                            } else {
                                meta.reader_waker = Some(cx.waker().clone());
                                Poll::Pending
                            }
                        }
                        ReaderState::Final(mut reader) => {
                            let chunk = reader.read().find(|c| !c.is_empty());
                            if let Some(chunk) = chunk {
                                log::trace!(
                                    "byte reader received final chunk: stream_id={} len={}",
                                    self.stream_id,
                                    chunk.len()
                                );
                                reader.commit_read(chunk.len()).unwrap();
                                if reader.readable_bytes() == 0 {
                                    self.terminal.set_finished();
                                }
                                wake_driver = true;
                                Poll::Ready(Ok(chunk))
                            } else {
                                log::debug!(
                                    "byte reader delivered clean eof: stream_id={}",
                                    self.stream_id
                                );
                                self.terminal.set_finished();
                                self.delivered = true;
                                Poll::Ready(Ok(Bytes::new()))
                            }
                        }
                        ReaderState::Finished => {
                            log::debug!(
                                "byte reader delivered clean eof: stream_id={}",
                                self.stream_id
                            );
                            self.terminal.set_finished();
                            self.delivered = true;
                            Poll::Ready(Ok(Bytes::new()))
                        }
                        ReaderState::Reset(code) => {
                            let error = QlStreamError::StreamReset {
                                code,
                                origin: ResetOrigin::Peer,
                            };
                            log::debug!(
                                "byte reader delivered terminal error: stream_id={} error={error:?}",
                                self.stream_id
                            );
                            self.delivered = true;
                            Poll::Ready(Err(error))
                        }
                    }
                }
                Err(_) => {
                    self.delivered = true;
                    let result = match self.terminal.load() {
                        Some(Ok(())) => Ok(Bytes::new()),
                        Some(Err(err)) => Err(err),
                        None => Err(QlStreamError::NoSession),
                    };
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

    pub async fn read(&mut self) -> Result<Bytes, QlStreamError> {
        poll_fn(|cx| self.poll_read(cx)).await
    }

    pub fn reset(&mut self, code: ResetCode) {
        if self.delivered {
            return;
        }
        log::debug!(
            "byte reader reset: stream_id={:?} code={:?}",
            self.stream_id,
            code
        );
        self.delivered = true;
        self.terminal.set_reset(code, ResetOrigin::Local);
        let driver_waker = {
            let mut core = self.shared.lock().unwrap();
            if let Ok(mut stream) = core.fsm.stream(self.stream_id) {
                stream.reset(StreamResetTarget::Reader, code);
            }
            core.wake_driver()
        };
        if let Some(waker) = driver_waker {
            waker.wake();
        }
    }
}

impl Drop for StreamReader {
    fn drop(&mut self) {
        self.reset(ResetCode::DROPPED);
    }
}
