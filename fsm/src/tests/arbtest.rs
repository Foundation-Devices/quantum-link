use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

use ::arbtest::{
    arbitrary::{Result as ArbResult, Unstructured},
    arbtest,
};
use bytes::Bytes;
use ql_common::{ResetCode, StreamId};

use super::*;
use crate::{
    state::LinkState, Event, PeerStatus, ReceiveError, ReceiveStage, StreamResetTarget, WriteId,
};

const SLOT_COUNT: usize = 4;

#[derive(Clone, Debug)]
enum Action {
    ConnectIk(Side),
    ConnectKk(Side),
    AdvanceMs(u8),
    OnTimer(Side),
    OnTimerBoth,
    Pump,
    TakeNext(Side),
    ConfirmTaken {
        side: Side,
        index: usize,
    },
    RejectTaken {
        side: Side,
        index: usize,
    },
    CaptureNext(Side),
    DeliverNext(Side),
    DropNext(Side),
    DeliverQueued {
        side: Side,
        index: usize,
    },
    DuplicateQueued {
        side: Side,
        index: usize,
    },
    DropQueued {
        side: Side,
        index: usize,
    },
    OpenStream {
        side: Side,
        slot: usize,
    },
    Write {
        side: Side,
        slot: usize,
        bytes: Vec<u8>,
    },
    Finish {
        side: Side,
        slot: usize,
    },
    Reset {
        side: Side,
        slot: usize,
    },
}

impl Action {
    fn confirm_taken(side: Side, index: usize) -> Self {
        Self::ConfirmTaken { side, index }
    }

    fn reject_taken(side: Side, index: usize) -> Self {
        Self::RejectTaken { side, index }
    }

    fn deliver_queued(side: Side, index: usize) -> Self {
        Self::DeliverQueued { side, index }
    }

    fn duplicate_queued(side: Side, index: usize) -> Self {
        Self::DuplicateQueued { side, index }
    }

    fn drop_queued(side: Side, index: usize) -> Self {
        Self::DropQueued { side, index }
    }

    fn open_stream(side: Side, slot: usize) -> Self {
        Self::OpenStream { side, slot }
    }

    fn write(side: Side, slot: usize, bytes: Vec<u8>) -> Self {
        Self::Write { side, slot, bytes }
    }

    fn finish(side: Side, slot: usize) -> Self {
        Self::Finish { side, slot }
    }

    fn reset(side: Side, slot: usize) -> Self {
        Self::Reset { side, slot }
    }
}

#[derive(Clone, Debug)]
struct TakenWrite {
    record: Vec<u8>,
    write_id: Option<WriteId>,
}

#[derive(Default)]
struct SideEventState {
    opened: BTreeSet<StreamId>,
    peer_statuses: Vec<PeerStatus>,
    last_peer_status: Option<PeerStatus>,
    session_epoch: usize,
    session_closed_epoch: Option<usize>,
}

impl SideEventState {
    fn note_peer_status(&mut self, status: PeerStatus) {
        if status == PeerStatus::Connected && self.last_peer_status != Some(PeerStatus::Connected) {
            self.session_epoch = self.session_epoch.saturating_add(1);
        }
        self.peer_statuses.push(status);
        self.last_peer_status = Some(status);
    }
}

struct Runner {
    harness: Harness,
    slots: [[Option<StreamId>; SLOT_COUNT]; 2],
    taken: [Vec<TakenWrite>; 2],
    pending: [Vec<Vec<u8>>; 2],
    receive_errors: Vec<(Side, ReceiveError)>,
    events: [SideEventState; 2],
    known_streams: BTreeSet<StreamId>,
    expected: [BTreeMap<StreamId, Vec<u8>>; 2],
    received: [BTreeMap<StreamId, Vec<u8>>; 2],
    finished_by: [BTreeSet<StreamId>; 2],
    reset_by: [BTreeSet<StreamId>; 2],
}

impl Runner {
    fn handshake() -> Self {
        let config = QlFsmConfig {
            session: SessionConfig {
                ack_delay: Duration::from_millis(5),
                retransmit_timeout: Duration::from_millis(15),
                peer_timeout: Duration::from_millis(80),
                ..SessionConfig::default()
            },
            handshake_timeout: Duration::from_millis(60),
            ..QlFsmConfig::default()
        };

        Self {
            harness: Harness::paired_known(config),
            slots: [[None; SLOT_COUNT]; 2],
            taken: [Vec::new(), Vec::new()],
            pending: [Vec::new(), Vec::new()],
            receive_errors: Vec::new(),
            events: [SideEventState::default(), SideEventState::default()],
            known_streams: BTreeSet::new(),
            expected: [BTreeMap::new(), BTreeMap::new()],
            received: [BTreeMap::new(), BTreeMap::new()],
            finished_by: [BTreeSet::new(), BTreeSet::new()],
            reset_by: [BTreeSet::new(), BTreeSet::new()],
        }
    }

    fn connected() -> Self {
        let config = QlFsmConfig {
            session: SessionConfig {
                ack_delay: Duration::from_millis(5),
                retransmit_timeout: Duration::from_millis(15),
                peer_timeout: Duration::from_secs(5),
                ..SessionConfig::default()
            },
            ..QlFsmConfig::default()
        };
        Self::connected_with_config(config)
    }

    fn connected_with_config(config: QlFsmConfig) -> Self {
        let connected_events = || SideEventState {
            last_peer_status: Some(PeerStatus::Connected),
            session_epoch: 1,
            ..SideEventState::default()
        };

        Self {
            harness: Harness::connected(config),
            slots: [[None; SLOT_COUNT]; 2],
            taken: [Vec::new(), Vec::new()],
            pending: [Vec::new(), Vec::new()],
            receive_errors: Vec::new(),
            events: [connected_events(), connected_events()],
            known_streams: BTreeSet::new(),
            expected: [BTreeMap::new(), BTreeMap::new()],
            received: [BTreeMap::new(), BTreeMap::new()],
            finished_by: [BTreeSet::new(), BTreeSet::new()],
            reset_by: [BTreeSet::new(), BTreeSet::new()],
        }
    }

    fn run(&mut self, actions: &[Action]) {
        for action in actions {
            self.apply(action);
            self.observe_and_assert();
        }

        self.cleanup();
        self.observe_and_assert();
        self.assert_quiesced();
    }

    #[allow(clippy::cognitive_complexity, clippy::too_many_lines)]
    fn apply(&mut self, action: &Action) {
        match action {
            Action::ConnectIk(side) => {
                let _ = self.harness.connect_ik(*side);
            }
            Action::ConnectKk(side) => {
                let _ = self.harness.connect_kk(*side);
            }
            Action::AdvanceMs(ms) => {
                self.harness
                    .advance(Duration::from_millis(u64::from(*ms) + 1));
            }
            Action::OnTimer(side) => self.harness.on_timer(*side),
            Action::OnTimerBoth => {
                self.harness.on_timer(Side::A);
                self.harness.on_timer(Side::B);
            }
            Action::Pump => self.capture_all_outbound(),
            Action::TakeNext(side) => {
                if let Some(write) = take_unconfirmed_outbound(&mut self.harness, *side) {
                    self.taken[side.idx()].push(write);
                }
            }
            Action::ConfirmTaken { side, index } => {
                if let Some(write) = take_taken(&mut self.taken[side.idx()], *index) {
                    confirm_taken(&mut self.harness, *side, &write);
                    self.pending[side.idx()].push(write.record);
                }
            }
            Action::RejectTaken { side, index } => {
                if let Some(write) = take_taken(&mut self.taken[side.idx()], *index) {
                    reject_taken(&mut self.harness, *side, &write);
                }
            }
            Action::CaptureNext(side) => {
                if let Some(record) = take_confirmed_outbound(&mut self.harness, *side) {
                    self.pending[side.idx()].push(record);
                }
            }
            Action::DeliverNext(side) => {
                if let Some(record) = take_confirmed_outbound(&mut self.harness, *side) {
                    self.deliver_to(opposite(*side), record);
                }
            }
            Action::DropNext(side) => {
                let _ = take_confirmed_outbound(&mut self.harness, *side);
            }
            Action::DeliverQueued { side, index } => {
                if let Some(record) = take_pending(&mut self.pending[side.idx()], *index) {
                    self.deliver_to(opposite(*side), record);
                }
            }
            Action::DuplicateQueued { side, index } => {
                if let Some(record) = peek_pending(&self.pending[side.idx()], *index) {
                    self.deliver_to(opposite(*side), record);
                }
            }
            Action::DropQueued { side, index } => {
                let _ = take_pending(&mut self.pending[side.idx()], *index);
            }
            Action::OpenStream { side, slot } => {
                let stream_id = self
                    .harness
                    .node_mut(*side)
                    .fsm
                    .open_stream(Box::from([1]), crate::StreamOptions::default())
                    .ok()
                    .map(|mut stream| stream.io().stream_id());
                if let Some(stream_id) = stream_id {
                    self.slots[side.idx()][*slot] = Some(stream_id);
                    self.known_streams.insert(stream_id);
                }
            }
            Action::Write { side, slot, bytes } => {
                if let Some(stream_id) = self.slots[side.idx()][*slot] {
                    let mut chunk = Bytes::copy_from_slice(bytes);
                    let accepted = self.harness.node_mut(*side).fsm.stream(stream_id).map_or(
                        0,
                        |mut stream| {
                            stream
                                .io()
                                .writer()
                                .active()
                                .map_or(0, |mut writer| writer.write(&mut chunk))
                        },
                    );
                    if accepted != 0 {
                        self.expected[opposite(*side).idx()]
                            .entry(stream_id)
                            .or_default()
                            .extend_from_slice(&bytes[..accepted]);
                    }
                }
            }
            Action::Finish { side, slot } => {
                if let Some(stream_id) = self.slots[side.idx()][*slot] {
                    let finished = self
                        .harness
                        .node_mut(*side)
                        .fsm
                        .stream(stream_id)
                        .is_ok_and(|mut stream| {
                            stream.io().writer().active().is_some_and(|writer| {
                                writer.finish();
                                true
                            })
                        });
                    if finished {
                        self.finished_by[side.idx()].insert(stream_id);
                    }
                }
            }
            Action::Reset { side, slot } => {
                if let Some(stream_id) = self.slots[side.idx()][*slot] {
                    let reset = self
                        .harness
                        .node_mut(*side)
                        .fsm
                        .stream(stream_id)
                        .is_ok_and(|mut stream| {
                            stream.reset(StreamResetTarget::Both, ResetCode::CANCELLED);
                            true
                        });
                    if reset {
                        self.reset_by[side.idx()].insert(stream_id);
                        self.slots[side.idx()][*slot] = None;
                    }
                }
            }
        }
    }

    fn observe_and_assert(&mut self) {
        self.drain_reads(Side::A);
        self.drain_reads(Side::B);
        let events_a = self.harness.drain_events(Side::A);
        let events_b = self.harness.drain_events(Side::B);
        self.process_events(Side::A, events_a);
        self.process_events(Side::B, events_b);
        self.assert_prefix_invariants();
        self.assert_legal_link_state();
        self.assert_receive_errors();
    }

    fn cleanup(&mut self) {
        let tick = self
            .harness
            .a
            .fsm
            .config
            .session
            .retransmit_timeout
            .max(self.harness.a.fsm.config.session.ack_delay)
            + Duration::from_millis(1);

        self.reject_all_taken();

        for _ in 0..12 {
            self.capture_all_outbound();
            self.flush_pending_in_order();
            self.capture_all_outbound();
            self.flush_pending_in_order();
            self.observe_and_assert();
            self.harness.advance(tick);
            self.harness.on_timer(Side::A);
            self.harness.on_timer(Side::B);
            self.capture_all_outbound();
            self.flush_pending_in_order();
            self.observe_and_assert();
            self.reject_all_taken();
        }
    }

    fn drain_reads(&mut self, side: Side) {
        for stream_id in self.known_streams.clone() {
            let appended = drain_stream(&mut self.harness.node_mut(side).fsm, stream_id);
            if !appended.is_empty() {
                self.received[side.idx()]
                    .entry(stream_id)
                    .or_default()
                    .extend_from_slice(&appended);
            }
        }
    }

    fn process_events(&mut self, side: Side, events: Vec<Event>) {
        for event in events {
            match event {
                Event::NewPeer => {}
                Event::PeerStatusChanged(status) => {
                    self.events[side.idx()].note_peer_status(status);
                }
                Event::Opened(stream_id) => {
                    assert!(
                        self.known_streams.contains(&stream_id),
                        "side {side:?} emitted Opened for unknown stream {stream_id:?}"
                    );
                    assert!(
                        self.events[side.idx()].opened.insert(stream_id),
                        "side {side:?} emitted duplicate Opened for {stream_id:?}"
                    );
                }
                Event::SessionClosed { .. } | Event::Unpaired { .. } => {
                    let state = &mut self.events[side.idx()];
                    assert!(
                        state.session_epoch > 0,
                        "side {side:?} emitted terminal event without a connected session"
                    );
                    assert!(
                        state.session_closed_epoch != Some(state.session_epoch),
                        "side {side:?} emitted duplicate terminal event in session epoch {}",
                        state.session_epoch
                    );
                    state.session_closed_epoch = Some(state.session_epoch);
                }
            }
        }
    }

    fn assert_prefix_invariants(&self) {
        for side in [Side::A, Side::B] {
            for (stream_id, received) in &self.received[side.idx()] {
                let expected = self.expected[side.idx()]
                    .get(stream_id)
                    .map_or(&[][..], Vec::as_slice);
                assert!(
                    expected.starts_with(received),
                    "side {side:?} observed non-prefix bytes on {stream_id:?}: received={received:?} expected={expected:?}"
                );
            }
        }
    }

    fn assert_legal_link_state(&self) {
        let a_connected = matches!(self.harness.a.fsm.state.link, LinkState::Connected(_));
        let b_connected = matches!(self.harness.b.fsm.state.link, LinkState::Connected(_));

        assert!(
            !a_connected || self.harness.a.fsm.peer().is_some(),
            "side A reached Connected without a bound peer"
        );
        assert!(
            !b_connected || self.harness.b.fsm.peer().is_some(),
            "side B reached Connected without a bound peer"
        );
    }

    fn assert_receive_errors(&self) {
        for (side, error) in &self.receive_errors {
            assert!(
                matches!(
                    error,
                    ReceiveError::NoSession
                        | ReceiveError::NoPeer
                        | ReceiveError::InvalidRemoteBundle
                        | ReceiveError::Wire {
                            stage: ReceiveStage::SessionPayload,
                            source: ql_wire::Error::InvalidPayload | ql_wire::Error::DecryptFailed,
                        }
                        | ReceiveError::Wire {
                            stage: ReceiveStage::IkHandshake | ReceiveStage::KkHandshake,
                            source: ql_wire::Error::InvalidPayload | ql_wire::Error::InvalidState,
                        }
                        | ReceiveError::Wire {
                            stage: ReceiveStage::XxHandshake,
                            source: ql_wire::Error::InvalidPayload
                                | ql_wire::Error::InvalidState
                                | ql_wire::Error::DecryptFailed,
                        }
                ),
                "unexpected receive error on side {side:?}: {error:?}"
            );
        }
    }

    fn assert_expected_delivered(&self, side: Side) {
        for (stream_id, expected) in &self.expected[side.idx()] {
            let received = self.received[side.idx()]
                .get(stream_id)
                .map_or(&[][..], Vec::as_slice);
            assert_eq!(
                received, expected,
                "side {side:?} did not receive full payload for {stream_id:?}"
            );
        }
    }

    fn assert_no_stream_events(&self) {
        assert!(
            self.known_streams.is_empty()
                && self
                    .events
                    .iter()
                    .all(|events| { events.opened.is_empty() }),
            "handshake-only property observed stream activity"
        );
    }

    fn assert_no_taken_writes(&self) {
        assert!(
            self.taken.iter().all(Vec::is_empty),
            "cleanup left taken writes queued"
        );
    }

    fn assert_quiesced(&mut self) {
        self.reject_all_taken();

        for _ in 0..8 {
            self.capture_all_outbound();
            if self.pending.iter().all(Vec::is_empty) {
                break;
            }
            self.flush_pending_in_order();
            self.observe_and_assert();
        }

        self.capture_all_outbound();
        assert!(
            self.pending.iter().all(Vec::is_empty) && self.taken.iter().all(Vec::is_empty),
            "cleanup did not quiesce: taken_a={} taken_b={} pending_a={} pending_b={}",
            self.taken[Side::A.idx()].len(),
            self.taken[Side::B.idx()].len(),
            self.pending[Side::A.idx()].len(),
            self.pending[Side::B.idx()].len()
        );
    }

    fn capture_all_outbound(&mut self) {
        for side in [Side::A, Side::B] {
            while let Some(record) = take_confirmed_outbound(&mut self.harness, side) {
                self.pending[side.idx()].push(record);
            }
        }
    }

    fn flush_pending_in_order(&mut self) {
        for side in [Side::A, Side::B] {
            while let Some(record) = pop_front_pending(&mut self.pending[side.idx()]) {
                self.deliver_to(opposite(side), record);
            }
        }
    }

    fn reject_all_taken(&mut self) {
        for side in [Side::A, Side::B] {
            while let Some(write) = self.taken[side.idx()].pop() {
                reject_taken(&mut self.harness, side, &write);
            }
        }
    }

    fn deliver_to(&mut self, side: Side, record: Vec<u8>) {
        if let Err(error) = deliver_to(&mut self.harness, side, record) {
            self.receive_errors.push((side, error));
        }
    }
}

fn take_unconfirmed_outbound(harness: &mut Harness, side: Side) -> Option<TakenWrite> {
    let write = harness.next_write(side)?;
    Some(TakenWrite {
        record: write.record,
        write_id: write.write_id,
    })
}

fn take_confirmed_outbound(harness: &mut Harness, side: Side) -> Option<Vec<u8>> {
    let write = take_unconfirmed_outbound(harness, side)?;
    confirm_taken(harness, side, &write);
    Some(write.record)
}

fn confirm_taken(harness: &mut Harness, side: Side, write: &TakenWrite) {
    if let Some(write_id) = write.write_id {
        harness.confirm_write(side, write_id);
    }
}

fn reject_taken(harness: &mut Harness, side: Side, write: &TakenWrite) {
    if let Some(write_id) = write.write_id {
        harness.reject_write(side, write_id);
    }
}

fn deliver_to(harness: &mut Harness, side: Side, record: Vec<u8>) -> Result<(), ReceiveError> {
    let time = harness.time();
    let Node { fsm, crypto } = harness.node_mut(side);
    fsm.receive(time, record, crypto).map(|_| ())
}

fn take_pending(pending: &mut Vec<Vec<u8>>, index: usize) -> Option<Vec<u8>> {
    if pending.is_empty() {
        return None;
    }

    Some(pending.remove(index % pending.len()))
}

fn peek_pending(pending: &[Vec<u8>], index: usize) -> Option<Vec<u8>> {
    if pending.is_empty() {
        return None;
    }

    Some(pending[index % pending.len()].clone())
}

fn pop_front_pending(pending: &mut Vec<Vec<u8>>) -> Option<Vec<u8>> {
    if pending.is_empty() {
        None
    } else {
        Some(pending.remove(0))
    }
}

fn take_taken(taken: &mut Vec<TakenWrite>, index: usize) -> Option<TakenWrite> {
    if taken.is_empty() {
        return None;
    }

    Some(taken.remove(index % taken.len()))
}

fn drain_stream(fsm: &mut QlFsm<()>, stream_id: StreamId) -> Vec<u8> {
    let mut out = Vec::new();
    let Ok(mut stream) = fsm.stream(stream_id) else {
        return out;
    };

    loop {
        let mut io = stream.io();
        let Some(mut reader) = io.reader().active() else {
            break;
        };
        let mut read = 0usize;
        for chunk in reader.read() {
            out.extend_from_slice(&chunk);
            read += chunk.len();
        }
        reader.commit_read(read).unwrap();
    }

    out
}

fn opposite(side: Side) -> Side {
    match side {
        Side::A => Side::B,
        Side::B => Side::A,
    }
}

fn arb_side(u: &mut Unstructured<'_>) -> ArbResult<Side> {
    Ok(if u.arbitrary()? { Side::A } else { Side::B })
}

fn arb_bytes(u: &mut Unstructured<'_>, min: usize, max: usize) -> ArbResult<Vec<u8>> {
    let len = u.int_in_range(min..=max)?;
    Ok(u.bytes(len)?.to_vec())
}

fn arb_actions(
    u: &mut Unstructured<'_>,
    max_len: usize,
    gen: impl Fn(&mut Unstructured<'_>) -> ArbResult<Action>,
) -> ArbResult<Vec<Action>> {
    let len = u.int_in_range(1..=max_len)?;
    let mut actions = Vec::with_capacity(len);
    for _ in 0..len {
        actions.push(gen(u)?);
    }
    Ok(actions)
}

#[test]
fn randomized_handshake_actions_quiesce() {
    arbtest(|u| {
        let actions = arb_actions(u, 63, |u| match u.int_in_range(0..=14)? {
            0 => Ok(Action::ConnectIk(arb_side(u)?)),
            1 => Ok(Action::ConnectKk(arb_side(u)?)),
            2 => Ok(Action::AdvanceMs(u.int_in_range(0..=39)?)),
            3 => Ok(Action::OnTimer(arb_side(u)?)),
            4 => Ok(Action::OnTimerBoth),
            5 => Ok(Action::Pump),
            6 => Ok(Action::TakeNext(arb_side(u)?)),
            7 => Ok(Action::confirm_taken(arb_side(u)?, u.int_in_range(0..=5)?)),
            8 => Ok(Action::reject_taken(arb_side(u)?, u.int_in_range(0..=5)?)),
            9 => Ok(Action::CaptureNext(arb_side(u)?)),
            10 => Ok(Action::DeliverNext(arb_side(u)?)),
            11 => Ok(Action::DropNext(arb_side(u)?)),
            12 => Ok(Action::deliver_queued(arb_side(u)?, u.int_in_range(0..=5)?)),
            13 => Ok(Action::duplicate_queued(
                arb_side(u)?,
                u.int_in_range(0..=5)?,
            )),
            _ => Ok(Action::drop_queued(arb_side(u)?, u.int_in_range(0..=5)?)),
        })?;
        let mut runner = Runner::handshake();
        runner.run(&actions);
        runner.assert_no_stream_events();
        Ok(())
    });
}

#[test]
fn randomized_stream_actions_preserve_integrity() {
    arbtest(|u| {
        let actions = arb_actions(u, 79, |u| match u.int_in_range(0..=16)? {
            0 => Ok(Action::AdvanceMs(u.int_in_range(0..=29)?)),
            1 => Ok(Action::OnTimer(arb_side(u)?)),
            2 => Ok(Action::OnTimerBoth),
            3 => Ok(Action::Pump),
            4 => Ok(Action::TakeNext(arb_side(u)?)),
            5 => Ok(Action::confirm_taken(arb_side(u)?, u.int_in_range(0..=5)?)),
            6 => Ok(Action::reject_taken(arb_side(u)?, u.int_in_range(0..=5)?)),
            7 => Ok(Action::CaptureNext(arb_side(u)?)),
            8 => Ok(Action::DeliverNext(arb_side(u)?)),
            9 => Ok(Action::DropNext(arb_side(u)?)),
            10 => Ok(Action::deliver_queued(arb_side(u)?, u.int_in_range(0..=5)?)),
            11 => Ok(Action::duplicate_queued(
                arb_side(u)?,
                u.int_in_range(0..=5)?,
            )),
            12 => Ok(Action::drop_queued(arb_side(u)?, u.int_in_range(0..=5)?)),
            13 => Ok(Action::open_stream(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
            )),
            14 => Ok(Action::write(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
                arb_bytes(u, 0, 23)?,
            )),
            15 => Ok(Action::finish(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
            )),
            _ => Ok(Action::reset(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
            )),
        })?;
        let mut runner = Runner::connected();
        runner.run(&actions);
        Ok(())
    });
}

#[test]
fn randomized_write_tracking_actions_quiesce() {
    arbtest(|u| {
        let actions = arb_actions(u, 79, |u| match u.int_in_range(0..=11)? {
            0 => Ok(Action::open_stream(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
            )),
            1 => Ok(Action::write(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
                arb_bytes(u, 0, 15)?,
            )),
            2 => Ok(Action::TakeNext(arb_side(u)?)),
            3 => Ok(Action::confirm_taken(arb_side(u)?, u.int_in_range(0..=5)?)),
            4 => Ok(Action::reject_taken(arb_side(u)?, u.int_in_range(0..=5)?)),
            5 => Ok(Action::deliver_queued(arb_side(u)?, u.int_in_range(0..=5)?)),
            6 => Ok(Action::duplicate_queued(
                arb_side(u)?,
                u.int_in_range(0..=5)?,
            )),
            7 => Ok(Action::drop_queued(arb_side(u)?, u.int_in_range(0..=5)?)),
            8 => Ok(Action::Pump),
            9 => Ok(Action::OnTimer(arb_side(u)?)),
            10 => Ok(Action::OnTimerBoth),
            _ => Ok(Action::AdvanceMs(u.int_in_range(0..=19)?)),
        })?;
        let mut runner = Runner::connected();
        runner.run(&actions);
        runner.assert_no_taken_writes();
        Ok(())
    });
}

#[test]
fn randomized_session_packet_loss_recovers() {
    arbtest(|u| {
        let payload = arb_bytes(u, 512, 2047)?;
        let actions = arb_actions(u, 95, |u| match u.int_in_range(0..=6)? {
            0 => Ok(Action::AdvanceMs(u.int_in_range(0..=19)?)),
            1 => Ok(Action::OnTimer(arb_side(u)?)),
            2 => Ok(Action::OnTimerBoth),
            3 => Ok(Action::Pump),
            4 => Ok(Action::deliver_queued(
                arb_side(u)?,
                u.int_in_range(0..=15)?,
            )),
            5 => Ok(Action::duplicate_queued(
                arb_side(u)?,
                u.int_in_range(0..=15)?,
            )),
            _ => Ok(Action::drop_queued(arb_side(u)?, u.int_in_range(0..=15)?)),
        })?;

        let config = QlFsmConfig {
            session: SessionConfig {
                ack_delay: Duration::from_millis(1),
                retransmit_timeout: Duration::from_millis(10),
                record_max_size: ql_wire::SessionRecordBuilder::MIN_CAPACITY + 94,
                pending_ack_range_limit: 512,
                ..SessionConfig::default()
            },
            ..QlFsmConfig::default()
        };
        let mut runner = Runner::connected_with_config(config);

        runner.apply(&Action::open_stream(Side::A, 0));
        runner.observe_and_assert();

        runner.apply(&Action::write(Side::A, 0, payload));
        runner.observe_and_assert();

        runner.apply(&Action::finish(Side::A, 0));
        runner.observe_and_assert();

        for action in &actions {
            runner.apply(action);
            runner.observe_and_assert();
        }

        runner.cleanup();
        runner.observe_and_assert();
        runner.assert_expected_delivered(Side::B);
        runner.assert_quiesced();
        Ok(())
    })
    .size_min(1024);
}

#[test]
fn randomized_terminal_actions_quiesce() {
    arbtest(|u| {
        let actions = arb_actions(u, 79, |u| match u.int_in_range(0..=13)? {
            0 => Ok(Action::open_stream(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
            )),
            1 => Ok(Action::write(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
                arb_bytes(u, 0, 15)?,
            )),
            2 => Ok(Action::finish(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
            )),
            3 => Ok(Action::reset(
                arb_side(u)?,
                u.int_in_range(0..=SLOT_COUNT - 1)?,
            )),
            4 => Ok(Action::TakeNext(arb_side(u)?)),
            5 => Ok(Action::confirm_taken(arb_side(u)?, u.int_in_range(0..=5)?)),
            6 => Ok(Action::reject_taken(arb_side(u)?, u.int_in_range(0..=5)?)),
            7 => Ok(Action::deliver_queued(arb_side(u)?, u.int_in_range(0..=5)?)),
            8 => Ok(Action::duplicate_queued(
                arb_side(u)?,
                u.int_in_range(0..=5)?,
            )),
            9 => Ok(Action::drop_queued(arb_side(u)?, u.int_in_range(0..=5)?)),
            10 => Ok(Action::Pump),
            11 => Ok(Action::OnTimer(arb_side(u)?)),
            12 => Ok(Action::OnTimerBoth),
            _ => Ok(Action::AdvanceMs(u.int_in_range(0..=19)?)),
        })?;
        let mut runner = Runner::connected();
        runner.run(&actions);
        Ok(())
    });
}
