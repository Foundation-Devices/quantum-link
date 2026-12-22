mod state;

use std::{
    future::{poll_fn, Future},
    pin::{pin, Pin},
    sync::{Arc, Mutex},
    task::{Context, Poll},
};

use ql_common::{StreamInfo, QID};
use ql_fsm::{Event, OutboundWrite, PeerStatus, WriteId};
use ql_wire::{PeerBundle, SessionCloseCode};

pub use self::state::{
    update_waker, ConnectAction, DriverCore, DriverStreamIo, StreamTerminal,
};
use crate::{
    io, log,
    platform::{QlInbound, QlPlatform, QlTimer},
    QlStream, Runtime,
};

impl<P: QlPlatform> Runtime<P> {
    #[allow(clippy::future_not_send)]
    pub async fn run(self) {
        let Self {
            mut platform,
            config,
            shared,
        } = self;

        let _guard = RunGuard(shared.clone());
        let max_writes = config.max_concurrent_message_writes.max(1);
        let mut terminal_write: Option<OutboundWrite> = None;
        let mut in_flight: Vec<InFlightWrite<P::WriteMessageFut<'_>>> = Vec::new();
        let mut events: Vec<DrainedEvent> = Vec::new();
        let mut pending_writes: Vec<(OutboundWrite, bool)> = Vec::new();

        let timer = platform.timer();
        let mut timer = pin!(timer);
        let inbound = platform.inbound();
        let mut inbound = pin!(inbound);
        let mut poll_cursor = 0usize;

        loop {
            let (deadline, closed) = {
                let mut core = shared.lock().unwrap();
                let control = std::mem::take(&mut core.control);
                let fsm = &mut core.fsm;

                if let Some(code) = control.close_session {
                    log::info!("closing session: code={code:?}");
                    fsm.close_session(code, platform.crypto());
                    drain_fsm_events(fsm, &shared, &mut events, &mut terminal_write);
                }
                if control.unpair {
                    log::info!("unpairing peer");
                    fsm.unpair(platform.crypto());
                    drain_fsm_events(fsm, &shared, &mut events, &mut terminal_write);
                }
                if let Some(peer) = control.bind_peer {
                    log::info!("binding peer");
                    fsm.bind_peer(peer);
                }
                if let Some(pairing) = control.pairing {
                    match pairing {
                        Some(token) => {
                            log::info!("arming inbound pairing");
                            fsm.arm_pairing(token);
                        }
                        None => {
                            log::info!("disarming inbound pairing");
                            fsm.disarm_pairing();
                        }
                    }
                }
                if let Some(action) = control.action {
                    match action {
                        ConnectAction::Ik => {
                            log::info!("starting IK connect");
                            if fsm.connect_ik(platform.now(), platform.crypto()).is_err() {
                                log::warn!("IK connect ignored: no bound peer");
                            }
                        }
                        ConnectAction::Xx(invite) => {
                            log::info!("starting XX pairing");
                            fsm.connect_xx(platform.now(), invite, platform.crypto());
                        }
                    }
                }

                drain_fsm_events(fsm, &shared, &mut events, &mut terminal_write);

                let slots = max_writes.saturating_sub(in_flight.len());
                for _ in 0..slots {
                    if let Some(write) = terminal_write.take() {
                        pending_writes.push((write, true));
                    } else if let Some(write) = fsm.take_next_write(platform.now(), platform.crypto()) {
                        pending_writes.push((write, false));
                    } else {
                        break;
                    }
                }

                let deadline = fsm.next_deadline();
                core.dirty = false;
                (deadline, core.closed)
            };

            deliver_events(&platform, &mut events);

            for (write, is_terminal) in pending_writes.drain(..) {
                log::trace!(
                    "queueing transport write: bytes={} write_id={:?}",
                    write.record.len(),
                    write.write_id
                );
                in_flight.push(InFlightWrite {
                    write_id: write.write_id,
                    is_terminal,
                    future: platform.write_message(write.record),
                });
            }

            if closed {
                log::debug!(
                    "runtime handle dropped: in_flight_writes={}",
                    in_flight.len()
                );
                let in_flight_terminal = in_flight
                    .iter()
                    .position(|write| write.is_terminal)
                    .map(|index| in_flight.swap_remove(index));
                in_flight.clear();

                {
                    let mut core = shared.lock().unwrap();
                    let fsm = &mut core.fsm;
                    fsm.close_session(SessionCloseCode::CANCELLED, platform.crypto());
                    drain_fsm_events(fsm, &shared, &mut events, &mut terminal_write);
                }
                deliver_events(&platform, &mut events);

                if let Some(write) = in_flight_terminal {
                    let _ = write.future.await;
                } else if let Some(write) = terminal_write.take() {
                    let _ = platform.write_message(write.record).await;
                }
                break;
            }

            timer.as_mut().set_deadline(deadline);

            let step = poll_fn(|cx| {
                next_step(
                    cx,
                    &shared,
                    inbound.as_mut(),
                    timer.as_mut(),
                    &mut in_flight,
                    poll_cursor,
                )
            })
            .await;
            poll_cursor = (poll_cursor + 1) % STEP_COUNT;

            match step {
                DriverStep::Wake => {}
                DriverStep::Inbound(bytes) => {
                    log::trace!("received transport frame: len={}", bytes.len());
                    let recv_err = {
                        let mut core = shared.lock().unwrap();
                        core.fsm
                            .receive(platform.now(), bytes, platform.crypto())
                            .err()
                    };
                    if let Some(e) = recv_err {
                        log::info!("receive rejected frame: error={e:?}");
                        platform.handle_recv_error(e);
                    }
                }
                DriverStep::WriteCompleted { index, success } => {
                    let write = in_flight.swap_remove(index);
                    let write_id = write.write_id;
                    log::trace!(
                        "write completed: success={success} index={index} write_id={write_id:?}",
                    );
                    if let Some(write_id) = write_id {
                        let mut core = shared.lock().unwrap();
                        core.fsm.complete_write(platform.now(), write_id, success);
                    }
                }
                DriverStep::TimerExpired => {
                    log::trace!("timer expired");
                    let mut core = shared.lock().unwrap();
                    core.fsm.on_timer(platform.now(), platform.crypto());
                }
            }
        }
        log::info!("runtime stopped");
    }
}

struct RunGuard(Arc<Mutex<DriverCore>>);

impl Drop for RunGuard {
    fn drop(&mut self) {
        if let Ok(mut core) = self.0.lock() {
            core.fsm.abort_session();
            core.waker = None;
        }
    }
}

struct InFlightWrite<F> {
    write_id: Option<WriteId>,
    is_terminal: bool,
    future: F,
}

enum DrainedEvent {
    NewPeer(PeerBundle),
    PeerStatusChanged(Option<QID>, PeerStatus),
    Opened(StreamInfo, QlStream),
}

enum DriverStep {
    Wake,
    Inbound(Vec<u8>),
    WriteCompleted { index: usize, success: bool },
    TimerExpired,
}

const STEP_COUNT: usize = 4;

fn next_step<T, F, I>(
    cx: &mut Context<'_>,
    shared: &Mutex<DriverCore>,
    mut inbound: Pin<&mut I>,
    mut timer: Pin<&mut T>,
    in_flight: &mut [InFlightWrite<F>],
    start: usize,
) -> Poll<DriverStep>
where
    T: QlTimer,
    F: Future<Output = bool> + Unpin,
    I: QlInbound,
{
    for offset in 0..STEP_COUNT {
        let step = (start + offset) % STEP_COUNT;
        let poll = match step {
            0 => {
                let mut core = shared.lock().unwrap();
                if core.dirty {
                    Poll::Ready(DriverStep::Wake)
                } else {
                    update_waker(&mut core.waker, cx.waker());
                    Poll::Pending
                }
            }
            1 => inbound.as_mut().poll_recv(cx).map(DriverStep::Inbound),
            2 => {
                for (index, write) in in_flight.iter_mut().enumerate() {
                    if let Poll::Ready(success) = Pin::new(&mut write.future).poll(cx) {
                        return Poll::Ready(DriverStep::WriteCompleted { index, success });
                    }
                }
                Poll::Pending
            }
            3 => timer
                .as_mut()
                .poll_wait(cx)
                .map(|()| DriverStep::TimerExpired),
            _ => unreachable!(),
        };
        if poll.is_ready() {
            return poll;
        }
    }

    Poll::Pending
}

fn drain_fsm_events(
    fsm: &mut ql_fsm::QlFsm<DriverStreamIo>,
    shared: &Arc<Mutex<DriverCore>>,
    events: &mut Vec<DrainedEvent>,
    terminal_write: &mut Option<OutboundWrite>,
) {
    while let Some(event) = fsm.poll_event() {
        log::trace!("polled FSM event: event={event:?}");
        match event {
            Event::NewPeer => {
                log::info!("new ql peer");
                if let Some(peer) = fsm.peer().cloned() {
                    events.push(DrainedEvent::NewPeer(peer));
                }
            }
            Event::PeerStatusChanged(status) => {
                let peer = fsm.peer().map(|peer| peer.qid);
                log::info!("peer status changed: peer={peer:?} status={status:?}");
                events.push(DrainedEvent::PeerStatusChanged(peer, status));
            }
            Event::Opened(stream_id) => {
                log::info!("inbound stream opened: stream_id={stream_id}");
                let Some(qid) = fsm.peer().map(|peer| peer.qid) else {
                    continue;
                };
                let Ok(mut stream) = fsm.stream(stream_id) else {
                    continue;
                };
                let (metadata, stream_io) = stream.split_mut();
                let header = Box::<[u8]>::from(stream_io.header());
                let (reader, writer, terminal) = io::new_stream(stream_id, shared.clone());
                metadata.initialize(terminal, stream_io);
                events.push(DrainedEvent::Opened(
                    StreamInfo {
                        qid,
                        stream_id,
                        header,
                    },
                    QlStream { writer, reader },
                ));
            }
            Event::SessionClosed { close, write } => {
                log::info!("session closed: frame={close:?}");
                *terminal_write = Some(*write);
            }
            Event::Unpaired { write } => {
                log::info!("peer unpaired");
                if let Some(write) = write {
                    *terminal_write = Some(*write);
                }
            }
        }
    }
}

fn deliver_events<P: QlPlatform>(platform: &P, events: &mut Vec<DrainedEvent>) {
    for event in events.drain(..) {
        match event {
            DrainedEvent::NewPeer(peer) => platform.persist_peer(peer),
            DrainedEvent::PeerStatusChanged(peer, status) => {
                platform.handle_peer_status(peer, status);
            }
            DrainedEvent::Opened(info, stream) => {
                log::info!(
                    "delivering inbound stream to platform: stream_id={}",
                    info.stream_id
                );
                platform.handle_inbound(info, stream);
            }
        }
    }
}
