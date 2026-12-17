//! HTTP/3's congestion control: BBR (v1, as Linux's TCP runs it). quinn's Cubic halves its
//! window at each loss: on a line that loses 0.5% at 80 ms it carried 4 Mbit/s where TCP with BBR
//! carries 700. quinn's own BBR (quinn-proto 0.11.19, "experimental") takes a sample of the rate
//! from the last two sends and the last two acks, so a burst of sends or acks reads as the line's
//! rate: its window grew to 134 MB on a line of 1 Gbit/s at 80 ms (10 MB in flight is the line)
//! and it sent all the client's flow control let it, a queue of 40-70 ms of its own.
//!
//! This one takes its samples as Linux's BBR does (a packet's delivery rate since it was sent, over
//! no less than the time it took to send) and keeps its model: the highest rate of the last 10
//! round trips, the lowest round trip of the last 10 s. quinn sends a window a smoothed round trip
//! (and paces at 1.25 times that), so the window is what sets the rate: the model's rate times the
//! phase's gain (2.89 to find the rate, 1.25, 0.75 and 1 to probe it) times the smoothed round
//! trip, within Linux's window for BBR (twice the line's bytes in flight). The line's own loss does
//! not shrink it: a round trip that loses 2% more than the line loses by itself (a queue that
//! overflows; BBRv2's threshold is a flat 2%) caps what is in flight at 0.7 of what was, and the
//! cap grows back a quarter a round; a whole flight lost (persistent congestion) starts it over
//! from a small window.

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};

/// The gain while it looks for the line's rate (2/ln 2): the rate doubles each round trip.
const HIGH_GAIN: f64 = 2.885;
/// The gains of ProbeBW's phases, a phase a round trip: one up to see if there is more, one down
/// to drain what that queued, six at the rate.
const CYCLE: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
/// Round trips the highest rate is kept for.
const BW_ROUNDS: u64 = 10;
/// How long the lowest round trip holds before ProbeRTT looks for it again, and how long that is.
const MIN_RTT_FOR: Duration = Duration::from_secs(10);
const PROBE_RTT_FOR: Duration = Duration::from_millis(200);
/// Packets in flight at the least (and in ProbeRTT).
const MIN_PACKETS: u64 = 4;
/// Sends remembered for samples at the most: older ones are let go (a send is one quinn transmit,
/// up to ten packets).
const MAX_SENT: usize = 1 << 16;

/// quinn's initial window (ten packets of 1200 bytes, RFC 9002's).
pub const INITIAL_WINDOW: u64 = 12_000;

/// The phases' start of each connection: not all in step.
static SEED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0x2545_F491_4F6C_DD1D);

pub struct Factory {
    pub initial_window: u64,
}

impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(now, current_mtu, self.initial_window))
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    Startup,
    Drain,
    ProbeBw,
    ProbeRtt,
}

/// A transmit: when, and how much the peer had acked by then.
#[derive(Clone, Copy, Debug)]
struct Sent {
    time: Instant,
    delivered: u64,
    delivered_time: Instant,
    first_sent: Instant,
    app_limited: bool,
}

/// A rate sample of one ACK frame: the newest send it acks.
#[derive(Clone, Copy, Debug)]
struct Sample {
    prior_delivered: u64,
    interval: Duration,
    app_limited: bool,
}

/// The highest value of the last `BW_ROUNDS` rounds (Kathleen Nichols' filter: three
/// samples, best, second best and third).
#[derive(Clone, Copy, Debug, Default)]
struct MaxFilter {
    s: [(u64, u64); 3],
}

impl MaxFilter {
    fn get(&self) -> u64 {
        self.s[0].1
    }

    fn update(&mut self, round: u64, v: u64) {
        let fresh = (round, v);
        if v >= self.s[0].1 || round.saturating_sub(self.s[2].0) > BW_ROUNDS {
            self.s = [fresh; 3];
            return;
        }
        if v >= self.s[1].1 {
            self.s[1] = fresh;
            self.s[2] = fresh;
        } else if v >= self.s[2].1 {
            self.s[2] = fresh;
        }
        // The best has aged out: the second takes its place, and so on.
        let dt = round.saturating_sub(self.s[0].0);
        if dt > BW_ROUNDS {
            self.s = [self.s[1], self.s[2], fresh];
            if round.saturating_sub(self.s[0].0) > BW_ROUNDS {
                self.s = [self.s[1], self.s[2], fresh];
            }
        } else if self.s[1].0 == self.s[0].0 && dt > BW_ROUNDS / 4 {
            self.s[1] = fresh;
            self.s[2] = fresh;
        } else if self.s[2].0 == self.s[1].0 && dt > BW_ROUNDS / 2 {
            self.s[2] = fresh;
        }
    }
}

#[derive(Clone, Debug)]
pub struct Bbr {
    mtu: u64,
    init_cwnd: u64,
    cwnd: u64,
    mode: Mode,
    // Delivery, as Linux's tcp_rate.c.
    delivered: u64,
    delivered_time: Instant,
    first_sent: Instant,
    sent: VecDeque<Sent>,
    sample: Option<Sample>,
    in_flight: u64,
    app_limited: bool,
    // The model.
    bw: MaxFilter,
    min_rtt: Option<Duration>,
    min_rtt_at: Instant,
    rtt_sample: Option<Duration>,
    /// quinn's smoothed round trip, by which it paces.
    srtt: Duration,
    round: u64,
    next_round_delivered: u64,
    round_start: bool,
    // Startup's end: the rate grew less than 25% three rounds in a row.
    full_bw: u64,
    full_bw_rounds: u32,
    full_bw_reached: bool,
    cycle: usize,
    cycle_at: Instant,
    probe_rtt_done: Option<Instant>,
    probe_rtt_round_done: bool,
    /// It sends again after nothing was in flight: a lowest round trip grown old in the quiet is
    /// taken anew from the first acks, without ProbeRTT (Linux's idle_restart).
    idle_restart: bool,
    // Bytes the acks bring in bunches beyond the rate: the window has room for them.
    ack_epoch: Instant,
    ack_epoch_acked: u64,
    extra_acked: [u64; 2],
    extra_acked_slot: usize,
    extra_acked_round: u64,
    // Loss: what this round lost and delivered, and the most it had in flight. A round that
    // lost 2% more than the line loses by itself (a queue that overflowed) caps the bytes in
    // flight at 0.7 of that, a cap that grows back a quarter a round.
    round_lost: u64,
    round_losses: u32,
    round_acked: u64,
    round_max_flight: u64,
    inflight_hi: Option<u64>,
    /// The loss (a fraction) of the last ten rounds large enough to tell, 200 packets and
    /// more: the least is what the line loses by itself. Till there is one, what all lost while
    /// it looks for the rate.
    round_loss: [f32; 10],
    round_loss_slot: usize,
    small_lost: u64,
    small_sent: u64,
    // A whole flight lost: back up to the window before it, as fast as acks come.
    prior_cwnd: u64,
    recovering: bool,
    acked_now: u64,
    rand: u64,
}

impl Bbr {
    pub fn new(now: Instant, mtu: u16, initial_window: u64) -> Self {
        let mtu = mtu as u64;
        let init = initial_window.max(MIN_PACKETS * mtu);
        Bbr {
            mtu,
            init_cwnd: init,
            cwnd: init,
            mode: Mode::Startup,
            delivered: 0,
            delivered_time: now,
            first_sent: now,
            sent: VecDeque::new(),
            sample: None,
            in_flight: 0,
            app_limited: false,
            bw: MaxFilter::default(),
            min_rtt: None,
            min_rtt_at: now,
            rtt_sample: None,
            srtt: Duration::ZERO,
            round: 0,
            next_round_delivered: 0,
            round_start: false,
            full_bw: 0,
            full_bw_rounds: 0,
            full_bw_reached: false,
            cycle: 0,
            cycle_at: now,
            probe_rtt_done: None,
            probe_rtt_round_done: false,
            idle_restart: false,
            ack_epoch: now,
            ack_epoch_acked: 0,
            extra_acked: [0; 2],
            extra_acked_slot: 0,
            extra_acked_round: 0,
            round_lost: 0,
            round_losses: 0,
            round_acked: 0,
            round_max_flight: 0,
            inflight_hi: None,
            round_loss: [f32::MAX; 10],
            round_loss_slot: 0,
            small_lost: 0,
            small_sent: 0,
            prior_cwnd: 0,
            recovering: false,
            acked_now: 0,
            rand: SEED.fetch_add(0x9E37_79B9_7F4A_7C15, std::sync::atomic::Ordering::Relaxed),
        }
    }

    fn min_cwnd(&self) -> u64 {
        MIN_PACKETS * self.mtu
    }

    /// Bytes a second.
    fn bw(&self) -> u64 {
        self.bw.get()
    }

    /// The line's bytes in flight times a gain; the initial window while there is no model.
    fn bdp(&self, gain: f64) -> u64 {
        let (bw, Some(rtt)) = (self.bw(), self.min_rtt) else { return self.init_cwnd };
        if bw == 0 {
            return self.init_cwnd;
        }
        ((bw as f64 * rtt.as_secs_f64() * gain) as u64).max(self.min_cwnd())
    }

    fn gain(&self) -> f64 {
        match self.mode {
            Mode::Startup => HIGH_GAIN,
            Mode::Drain => 1.0 / HIGH_GAIN,
            Mode::ProbeBw => CYCLE[self.cycle],
            Mode::ProbeRtt => 1.0,
        }
    }

    /// The window the model wants. quinn sends a window a smoothed round trip, so a window of
    /// the rate times the gain times that round trip is BBR's pace: a queue others keep (TCP's
    /// BBR keeps up to the line's bytes in flight) does not slow it, and one of its own does not
    /// grow at a gain of 1. Never more than Linux's window for BBR: twice the line's bytes in
    /// flight (2.89 times while it looks for the rate), what the acks bring in bunches on top.
    fn target(&self) -> u64 {
        let (bw, Some(min_rtt)) = (self.bw(), self.min_rtt) else { return self.init_cwnd.max(self.cwnd) };
        if bw == 0 {
            return self.init_cwnd.max(self.cwnd);
        }
        let extra = if self.full_bw_reached { self.extra_acked[0].max(self.extra_acked[1]) } else { 0 };
        let extra = extra.min(bw / 10).min(self.cwnd);
        let cap = self.bdp(self.gain().max(2.0)) + extra;
        let paced = (bw as f64 * self.srtt.max(min_rtt).as_secs_f64() * self.gain()) as u64;
        paced.min(cap) + 2 * MIN_PACKETS * self.mtu
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.rand = self.rand.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        // A phase at random, but not the one that drains.
        let r = (self.rand >> 33) as usize % (CYCLE.len() - 1);
        self.cycle = if r == 0 { 0 } else { r + 1 };
        self.cycle_at = now;
    }

    fn update_cycle(&mut self, now: Instant) {
        if self.mode != Mode::ProbeBw {
            return;
        }
        let gain = CYCLE[self.cycle];
        let rtt = self.min_rtt.unwrap_or(Duration::from_millis(100));
        let full_length = now.saturating_duration_since(self.cycle_at) > rtt;
        let next = if gain > 1.0 {
            // Up: at least a round trip, and till the bytes in flight got there or a loss says
            // the queue is full.
            full_length && (self.round_losses > 0 || self.in_flight >= self.bdp(gain))
        } else if gain < 1.0 {
            // Down: till the queue is drained, a round trip at most.
            full_length || self.in_flight <= self.bdp(1.0)
        } else {
            full_length
        };
        if next {
            self.cycle = (self.cycle + 1) % CYCLE.len();
            self.cycle_at = now;
        }
    }

    fn check_full_bw(&mut self) {
        if self.full_bw_reached || !self.round_start || self.sample.is_none_or(|s| s.app_limited) {
            return;
        }
        let bw = self.bw();
        if bw >= self.full_bw + self.full_bw / 4 {
            self.full_bw = bw;
            self.full_bw_rounds = 0;
            return;
        }
        self.full_bw_rounds += 1;
        if self.full_bw_rounds >= 3 {
            self.full_bw_reached = true;
        }
    }

    fn update_probe_rtt(&mut self, now: Instant) {
        let expired = now.saturating_duration_since(self.min_rtt_at) > MIN_RTT_FOR;
        if let Some(rtt) = self.rtt_sample.take() {
            if expired || self.min_rtt.is_none_or(|m| rtt <= m) {
                self.min_rtt = Some(rtt);
                self.min_rtt_at = now;
            }
        }
        // A connection that was quiet has no queue of its own to drain: its first acks' round
        // trip is the line's. 15 s of quiet put it in ProbeRTT at the first acks, a window of four
        // packets: 20 Mbit/s the first 400 ms on a line of 100 at 80 ms.
        if expired && !self.idle_restart && self.mode != Mode::ProbeRtt && self.min_rtt.is_some() {
            self.mode = Mode::ProbeRtt;
            self.prior_cwnd = self.prior_cwnd.max(self.cwnd);
            self.probe_rtt_done = None;
        }
        if self.mode != Mode::ProbeRtt {
            return;
        }
        match self.probe_rtt_done {
            None if self.in_flight <= self.min_cwnd() => {
                self.probe_rtt_done = Some(now + PROBE_RTT_FOR);
                self.probe_rtt_round_done = false;
                self.next_round_delivered = self.delivered;
            }
            Some(done) => {
                if self.round_start {
                    self.probe_rtt_round_done = true;
                }
                if self.probe_rtt_round_done && now >= done {
                    self.min_rtt_at = now;
                    self.cwnd = self.cwnd.max(self.prior_cwnd);
                    self.prior_cwnd = 0;
                    if self.full_bw_reached {
                        self.enter_probe_bw(now);
                    } else {
                        self.mode = Mode::Startup;
                    }
                }
            }
            None => {}
        }
    }

    fn update_ack_aggregation(&mut self, now: Instant, acked: u64) {
        if self.round_start {
            self.extra_acked_round += 1;
            if self.extra_acked_round >= 5 {
                self.extra_acked_round = 0;
                self.extra_acked_slot ^= 1;
                self.extra_acked[self.extra_acked_slot] = 0;
            }
        }
        let bw = self.bw();
        let expected = (bw as f64 * now.saturating_duration_since(self.ack_epoch).as_secs_f64()) as u64;
        let mut expected = expected;
        // The acks came at the rate or slower: a new epoch.
        if self.ack_epoch_acked <= expected || self.ack_epoch_acked + acked >= 1 << 40 {
            self.ack_epoch_acked = 0;
            self.ack_epoch = now;
            expected = 0;
        }
        self.ack_epoch_acked += acked;
        let extra = (self.ack_epoch_acked - expected).min(self.cwnd);
        let slot = &mut self.extra_acked[self.extra_acked_slot];
        *slot = (*slot).max(extra);
    }

    fn set_cwnd(&mut self, acked: u64) {
        if self.mode == Mode::ProbeRtt {
            self.cwnd = self.cwnd.min(self.min_cwnd());
            return;
        }
        let target = self.target();
        if self.recovering {
            self.cwnd += acked;
            if self.cwnd >= self.prior_cwnd.min(target) {
                self.recovering = false;
                self.prior_cwnd = 0;
            }
            return;
        }
        if self.full_bw_reached {
            self.cwnd = (self.cwnd + acked).min(target);
        } else if self.cwnd < target || self.delivered < self.init_cwnd {
            self.cwnd += acked;
        }
        if let Some(hi) = self.inflight_hi {
            self.cwnd = self.cwnd.min(hi);
        }
        self.cwnd = self.cwnd.max(self.min_cwnd());
    }

    /// A round is over: did it lose more than a line loses by itself?
    fn end_round(&mut self, now: Instant) {
        let (lost, acked, losses, flight) = (self.round_lost, self.round_acked, self.round_losses, self.round_max_flight);
        self.round_lost = 0;
        self.round_acked = 0;
        self.round_losses = 0;
        self.round_max_flight = 0;
        // What a line loses by itself it loses every round, a queue that overflows in some
        // rounds and not in others: a round is high when it loses 2% more than the least of the
        // last ten large rounds (and more than chance spreads that over a round of its size: two
        // standard deviations). Till a round was large, what Startup lost: a line that loses 5%
        // ended it at 2 Mbit/s. A few losses in a small round are the line's own: 8 at the
        // least, as BBRv2's Startup.
        let sent = lost + acked;
        let packets = (sent / self.mtu).max(1) as f64;
        let least = self.round_loss.iter().copied().fold(f32::MAX, f32::min);
        let own = if least != f32::MAX {
            least as f64
        } else if self.small_sent > 0 && !self.full_bw_reached {
            self.small_lost as f64 / self.small_sent as f64
        } else {
            0.0
        };
        if packets >= 200.0 {
            self.round_loss[self.round_loss_slot] = lost as f32 / sent as f32;
            self.round_loss_slot = (self.round_loss_slot + 1) % self.round_loss.len();
        } else if least == f32::MAX {
            self.small_lost += lost;
            self.small_sent += sent;
        }
        let over = own + 0.02 + 2.0 * (own * (1.0 - own) / packets).sqrt();
        let high = losses >= 8 && lost as f64 > over * sent as f64;
        if high {
            let hi = (flight / 10 * 7).max(self.min_cwnd());
            self.inflight_hi = Some(self.inflight_hi.map_or(hi, |h| h.min(hi)));
            if self.mode == Mode::Startup {
                self.full_bw_reached = true;
            }
            if self.mode == Mode::ProbeBw && CYCLE[self.cycle] > 1.0 {
                self.cycle += 1;
                self.cycle_at = now;
            }
        } else if let Some(hi) = self.inflight_hi {
            // Room again: the cap goes up a quarter a round, and once well over the model's need,
            // away.
            if flight + 2 * self.mtu >= hi {
                let hi = hi + (hi / 4).max(self.mtu);
                self.inflight_hi = (hi < 4 * self.bdp(1.0)).then_some(hi);
            }
        }
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, now: Instant, _bytes: u64, _last_packet_number: u64) {
        // quinn's bytes here are the whole batch so far: a send's size is not needed, only when
        // it went and what had been delivered by then.
        if self.in_flight == 0 {
            self.first_sent = now;
            self.delivered_time = now;
            self.idle_restart = true;
        }
        if self.sent.back().is_some_and(|s| s.time == now) {
            return;
        }
        if self.sent.len() >= MAX_SENT {
            self.sent.pop_front();
        }
        self.sent.push_back(Sent { time: now, delivered: self.delivered, delivered_time: self.delivered_time, first_sent: self.first_sent, app_limited: self.app_limited });
    }

    fn on_ack(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, rtt: &quinn_proto::RttEstimator) {
        self.acked(now, sent, bytes, app_limited, rtt.get());
    }

    fn on_end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool, _largest: Option<u64>) {
        self.end_acks(now, in_flight, app_limited);
    }

    fn on_congestion_event(&mut self, _now: Instant, _sent: Instant, is_persistent_congestion: bool, lost_bytes: u64) {
        self.lost(lost_bytes, is_persistent_congestion);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu as u64;
        self.cwnd = self.cwnd.max(self.min_cwnd());
    }

    fn window(&self) -> u64 {
        self.cwnd
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut m = ControllerMetrics::default();
        m.congestion_window = self.cwnd;
        m
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        self.init_cwnd
    }

    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

impl Bbr {
    /// A packet sent at `sent` is acked (quinn's on_ack, with its smoothed round trip).
    fn acked(&mut self, now: Instant, sent: Instant, bytes: u64, app_limited: bool, srtt: Duration) {
        self.srtt = srtt;
        self.app_limited = app_limited;
        self.delivered += bytes;
        self.delivered_time = now;
        self.acked_now += bytes;
        let rtt = now.saturating_duration_since(sent);
        self.rtt_sample = Some(self.rtt_sample.map_or(rtt, |r| r.min(rtt)));
        let Ok(i) = self.sent.binary_search_by(|s| s.time.cmp(&sent)) else { return };
        let p = self.sent[i];
        if self.sample.is_none_or(|s| p.delivered >= s.prior_delivered) {
            let send_elapsed = p.time.saturating_duration_since(p.first_sent);
            let ack_elapsed = now.saturating_duration_since(p.delivered_time);
            self.first_sent = p.time;
            self.sample = Some(Sample { prior_delivered: p.delivered, interval: send_elapsed.max(ack_elapsed), app_limited: p.app_limited });
        }
    }

    /// The ACK frame's acks are all in.
    fn end_acks(&mut self, now: Instant, in_flight: u64, app_limited: bool) {
        self.in_flight = in_flight;
        self.app_limited = app_limited;
        let acked = std::mem::take(&mut self.acked_now);
        self.round_acked += acked;
        self.round_max_flight = self.round_max_flight.max(in_flight + acked);
        // Sends older than the newest acked one are acked or lost by now.
        if let Some(s) = self.sample {
            while self.sent.front().is_some_and(|f| f.delivered < s.prior_delivered) {
                self.sent.pop_front();
            }
        }
        self.round_start = false;
        if let Some(s) = self.sample {
            if s.prior_delivered >= self.next_round_delivered {
                self.next_round_delivered = self.delivered;
                self.round += 1;
                self.round_start = true;
            }
            // A sample over less than the lowest round trip says more than the line can.
            let min = self.min_rtt.unwrap_or_default();
            if !s.interval.is_zero() && s.interval >= min {
                let bw = ((self.delivered - s.prior_delivered) as f64 / s.interval.as_secs_f64()) as u64;
                if !s.app_limited || bw >= self.bw() {
                    self.bw.update(self.round, bw);
                }
            }
        }
        if self.round_start {
            self.end_round(now);
        }
        self.update_cycle(now);
        self.check_full_bw();
        if self.mode == Mode::Startup && self.full_bw_reached {
            self.mode = Mode::Drain;
        }
        if self.mode == Mode::Drain && self.in_flight <= self.bdp(1.0) {
            self.enter_probe_bw(now);
        }
        self.update_probe_rtt(now);
        if acked > 0 {
            self.idle_restart = false;
        }
        self.update_ack_aggregation(now, acked);
        self.set_cwnd(acked);
        self.sample = None;
    }

    /// Packets are lost: `bytes` of them, or a whole flight (persistent congestion).
    fn lost(&mut self, bytes: u64, is_persistent_congestion: bool) {
        if is_persistent_congestion {
            // From a small window again, the model kept: as quinn's Cubic, after a line that
            // was gone for a while.
            self.prior_cwnd = self.prior_cwnd.max(self.cwnd);
            self.cwnd = self.min_cwnd();
            self.recovering = true;
            return;
        }
        self.round_lost += bytes;
        self.round_losses += 1;
    }
}

#[cfg(test)]
mod tests {
    //! A line in a simulation: a bottleneck of a rate with a queue, a delay each way and random
    //! loss, senders that pace and detect loss as quinn does (1.25 windows a smoothed round trip;
    //! a packet three behind an acked one is lost).
    use super::*;
    use std::collections::{BTreeMap, BinaryHeap};
    use std::cmp::Reverse;

    const MTU: u64 = 1200;

    struct Flow {
        cc: Bbr,
        next_pn: u64,
        in_flight: BTreeMap<u64, (Instant, u64)>,
        bytes: u64,
        largest_acked: Option<u64>,
        srtt: Option<Duration>,
        latest: Duration,
        min_rtt: Duration,
        next_send: Instant,
        delivered: u64,
        start: Instant,
        on: bool,
        peak_cwnd: u64,
        /// A sender with a window of its own (no congestion control), that keeps a queue.
        fixed: Option<u64>,
        delay_sum: f64,
        delay_n: u64,
        /// What the application has to send, bytes a second (app-limited below the line's rate).
        limit: Option<f64>,
        /// Times it went into ProbeRTT.
        probe_rtts: u32,
        /// The pacer's next send, when one is due.
        timer: Option<Instant>,
        /// Packets sent, and dropped by a full queue.
        sent: u64,
        dropped: u64,
    }

    enum Ev {
        /// A flow may send.
        Send(usize),
        /// A packet leaves the queue onto the wire.
        Dequeue,
        /// A packet reaches the receiver, its ack the sender.
        Ack(usize, u64, Instant, Duration),
        /// The senders' probe timers (every 50 ms).
        Tick,
    }

    struct Line {
        rate: f64,
        delay: Duration,
        loss: f64,
        queue_limit: u64,
        down: Option<(Instant, Instant)>,
    }

    struct Sim {
        t0: Instant,
        now: Instant,
        evs: BinaryHeap<Reverse<(Instant, u64)>>,
        ev: BTreeMap<u64, Ev>,
        seq: u64,
        queue: VecDeque<(usize, u64, Instant)>,
        queued: u64,
        busy: bool,
        flows: Vec<Flow>,
        line: Line,
        rng: u64,
    }

    impl Sim {
        fn new(line: Line) -> Self {
            let t0 = Instant::now();
            let mut s = Sim { t0, now: t0, evs: BinaryHeap::new(), ev: BTreeMap::new(), seq: 0, queue: VecDeque::new(), queued: 0, busy: false, flows: Vec::new(), line, rng: 0x1234_5678 };
            s.at(t0, Ev::Tick);
            s
        }

        fn at(&mut self, t: Instant, e: Ev) {
            self.seq += 1;
            self.evs.push(Reverse((t, self.seq)));
            self.ev.insert(self.seq, e);
        }

        fn random(&mut self) -> f64 {
            self.rng ^= self.rng << 13;
            self.rng ^= self.rng >> 7;
            self.rng ^= self.rng << 17;
            (self.rng >> 11) as f64 / (1u64 << 53) as f64
        }

        fn add(&mut self, at: Duration) -> usize {
            let start = self.t0 + at;
            let cc = Bbr::new(start, MTU as u16, 10 * MTU);
            self.flows.push(Flow { cc, next_pn: 0, in_flight: BTreeMap::new(), bytes: 0, largest_acked: None, srtt: None, latest: Duration::ZERO, min_rtt: Duration::MAX, next_send: start, delivered: 0, start, on: true, peak_cwnd: 0, fixed: None, delay_sum: 0.0, delay_n: 0, limit: None, probe_rtts: 0, timer: None, sent: 0, dropped: 0 });
            let i = self.flows.len() - 1;
            self.at(start, Ev::Send(i));
            i
        }

        fn send(&mut self, i: usize) {
            let now = self.now;
            let f = &mut self.flows[i];
            if !f.on {
                return;
            }
            if now < f.next_send {
                // One pacer's send due at a time (an ack's wake-up finds it set).
                let t = f.next_send;
                if f.timer != Some(t) {
                    f.timer = Some(t);
                    self.at(t, Ev::Send(i));
                }
                return;
            }
            f.timer = None;
            let bytes = f.bytes;
            let w = f.fixed.unwrap_or_else(|| f.cc.window());
            f.peak_cwnd = f.peak_cwnd.max(w);
            if bytes + MTU > w {
                return;
            }
            let pn = f.next_pn;
            f.next_pn += 1;
            f.in_flight.insert(pn, (now, MTU));
            f.bytes += MTU;
            f.cc.on_sent(now, MTU, pn);
            // Paced as quinn: 1.25 windows a smoothed round trip.
            let rtt = f.srtt.unwrap_or(Duration::from_millis(333));
            f.next_send = now + rtt.mul_f64(MTU as f64 / (w as f64 * 1.25));
            if let Some(l) = f.limit {
                f.next_send = f.next_send.max(now + Duration::from_secs_f64(MTU as f64 / l));
            }
            let next = f.next_send;
            f.timer = Some(next);
            self.at(next, Ev::Send(i));
            // Onto the bottleneck's queue, or dropped there.
            let down = self.line.down.is_some_and(|(a, b)| now >= a && now < b);
            self.flows[i].sent += 1;
            if down || self.queued + MTU > self.line.queue_limit {
                self.flows[i].dropped += !down as u64;
                return;
            }
            self.queue.push_back((i, pn, now));
            self.queued += MTU;
            if !self.busy {
                self.busy = true;
                let t = now + Duration::from_secs_f64(MTU as f64 / self.line.rate);
                self.at(t, Ev::Dequeue);
            }
        }

        fn dequeue(&mut self) {
            let Some((i, pn, enq)) = self.queue.pop_front() else {
                self.busy = false;
                return;
            };
            self.queued -= MTU;
            let wait = self.now.saturating_duration_since(enq);
            // Both ways' delay. A lost ack is in the next one (QUIC acks ranges): only data is lost.
            if self.random() >= self.line.loss {
                let t = self.now + 2 * self.line.delay;
                self.at(t, Ev::Ack(i, pn, enq, wait));
            }
            if self.queue.is_empty() {
                self.busy = false;
            } else {
                let t = self.now + Duration::from_secs_f64(MTU as f64 / self.line.rate);
                self.at(t, Ev::Dequeue);
            }
        }

        fn ack(&mut self, i: usize, pn: u64, wait: Duration) {
            let now = self.now;
            let f = &mut self.flows[i];
            let Some((sent, size)) = f.in_flight.remove(&pn) else { return };
            f.bytes -= size;
            f.delay_sum += wait.as_secs_f64();
            f.delay_n += 1;
            let rtt = now - sent;
            f.min_rtt = f.min_rtt.min(rtt);
            f.latest = rtt;
            f.srtt = Some(f.srtt.map_or(rtt, |s| s.mul_f64(0.875) + rtt.mul_f64(0.125)));
            f.delivered += size;
            let srtt = f.srtt.unwrap_or(rtt);
            let app_limited = f.limit.is_some();
            f.cc.acked(now, sent, size, app_limited, srtt);
            f.largest_acked = Some(f.largest_acked.map_or(pn, |l| l.max(pn)));
            // Lost: three or more behind the largest acked, or sent 9/8 round trips before.
            let largest = f.largest_acked.unwrap_or(0);
            let srtt = f.srtt.unwrap_or_default().max(f.latest);
            let lost: Vec<u64> = f.in_flight.iter().take_while(|(p, (t, _))| **p < largest && (**p + 3 <= largest || now.saturating_duration_since(*t) > srtt.mul_f64(1.125) + Duration::from_millis(1))).map(|(p, _)| *p).collect();
            let mut lost_bytes = 0;
            let mut last_sent = None;
            for p in &lost {
                if let Some((t, s)) = f.in_flight.remove(p) {
                    f.bytes -= s;
                    lost_bytes += s;
                    last_sent = Some(t);
                }
            }
            // A whole flight lost (the line was down): persistent congestion.
            let persistent = lost.len() as u64 > 3 && last_sent.is_some_and(|t| now.saturating_duration_since(t) > 3 * srtt) && f.in_flight.is_empty();
            if last_sent.is_some() {
                f.cc.lost(lost_bytes, persistent);
            }
            let probing = f.cc.mode == Mode::ProbeRtt;
            f.cc.end_acks(now, f.bytes, app_limited);
            if !probing && f.cc.mode == Mode::ProbeRtt {
                f.probe_rtts += 1;
            }
            // A window that had no room may have some now.
            self.at(now, Ev::Send(i));
        }

        /// A sender whose packets all went (the line was down) has nothing acked to go on: its
        /// probe timer sends again, and declares the rest lost.
        fn probe(&mut self) {
            let now = self.now;
            for i in 0..self.flows.len() {
                let f = &mut self.flows[i];
                let pto = f.srtt.unwrap_or(Duration::from_millis(333)) * 3;
                if let Some((_, (t, _))) = f.in_flight.iter().next() {
                    if now.saturating_duration_since(*t) > pto {
                        let lost: u64 = f.in_flight.values().map(|v| v.1).sum();
                        f.in_flight.clear();
                        f.bytes = 0;
                        f.cc.lost(lost, true);
                        f.cc.end_acks(now, 0, false);
                        self.at(now, Ev::Send(i));
                    }
                }
            }
        }

        fn run(&mut self, until: Duration) {
            let end = self.t0 + until;
            while let Some(Reverse((t, s))) = self.evs.pop() {
                if t > end {
                    self.evs.push(Reverse((t, s)));
                    break;
                }
                self.now = t;
                match self.ev.remove(&s) {
                    Some(Ev::Tick) => {
                        self.probe();
                        self.at(t + Duration::from_millis(50), Ev::Tick);
                    }
                    Some(Ev::Send(i)) => self.send(i),
                    Some(Ev::Dequeue) => self.dequeue(),
                    Some(Ev::Ack(i, pn, _, wait)) => self.ack(i, pn, wait),
                    None => {}
                }
            }
            self.now = end;
        }

        /// A flow stops sending, or starts again.
        fn switch(&mut self, i: usize, on: bool) {
            self.flows[i].on = on;
            if on {
                let now = self.now;
                self.at(now, Ev::Send(i));
            }
        }

        /// Mbit/s a flow got from `from` on.
        fn mbit(&self, i: usize, bytes_before: u64, from: Duration) -> f64 {
            let f = &self.flows[i];
            (f.delivered - bytes_before) as f64 * 8.0 / (self.now - (self.t0 + from).max(f.start)).as_secs_f64() / 1e6
        }
    }

    fn line(mbit: f64, rtt_ms: u64, loss: f64, queue_ms: u64) -> Line {
        let rate = mbit * 1e6 / 8.0;
        Line { rate, delay: Duration::from_millis(rtt_ms / 2), loss, queue_limit: ((rate * queue_ms as f64 / 1000.0) as u64).max(10 * MTU), down: None }
    }

    /// Runs till `from`, then till `to`: Mbit/s of each flow in between.
    fn between(s: &mut Sim, from: u64, to: u64) -> Vec<f64> {
        s.run(Duration::from_secs(from));
        let before: Vec<u64> = s.flows.iter().map(|f| f.delivered).collect();
        s.run(Duration::from_secs(to));
        (0..s.flows.len()).map(|i| s.mbit(i, before[i], Duration::from_secs(from))).collect()
    }

    #[test]
    fn a_lossy_line_is_kept_full() {
        // 0.5% lost at 80 ms: Cubic halving at each loss gets a few Mbit/s of 100.
        let mut s = Sim::new(line(100.0, 80, 0.005, 200));
        s.add(Duration::ZERO);
        let m = between(&mut s, 5, 25);
        let c = &s.flows[0].cc;
        eprintln!("{:?} bw {} min_rtt {:?} cwnd {} hi {:?} full {}", c.mode, c.bw(), c.min_rtt, c.cwnd, c.inflight_hi, c.full_bw_reached);
        assert!(m[0] > 75.0, "{m:?}");
        let mut s = Sim::new(line(100.0, 150, 0.01, 200));
        s.add(Duration::ZERO);
        let m = between(&mut s, 5, 25);
        assert!(m[0] > 65.0, "{m:?}");
    }

    #[test]
    fn its_own_queue_is_short() {
        // A deep buffer (1 s): the window stays near the line's bytes in flight (500 KB), and
        // the queue it keeps short, where quinn's BBR filled the buffer.
        let mut s = Sim::new(line(100.0, 40, 0.0, 1000));
        s.add(Duration::ZERO);
        let m = between(&mut s, 3, 3);
        let _ = m;
        s.flows[0].delay_sum = 0.0;
        s.flows[0].delay_n = 0;
        s.flows[0].peak_cwnd = 0;
        let m = between(&mut s, 3, 20);
        let f = &s.flows[0];
        let wait = f.delay_sum / f.delay_n as f64 * 1000.0;
        assert!(m[0] > 90.0, "{m:?}");
        assert!(wait < 15.0, "queue {wait} ms");
        assert!(f.peak_cwnd < 3 * 500_000, "cwnd {}", f.peak_cwnd);
    }

    #[test]
    fn a_shallow_buffer_is_kept_full() {
        let mut s = Sim::new(line(100.0, 80, 0.0, 5));
        s.add(Duration::ZERO);
        let m = between(&mut s, 5, 20);
        assert!(m[0] > 70.0, "{m:?}");
    }

    #[test]
    fn two_share_the_line() {
        // The second comes when the first has the line: within some seconds they share it.
        let mut s = Sim::new(line(100.0, 40, 0.0, 100));
        s.add(Duration::ZERO);
        s.add(Duration::from_secs(3));
        let m = between(&mut s, 12, 30);
        let all = m[0] + m[1];
        assert!(all > 85.0, "{m:?}");
        assert!(m[0] / all > 0.3 && m[1] / all > 0.3, "{m:?}");
    }

    #[test]
    fn a_queue_others_keep_does_not_starve_it() {
        // TCP's BBR beside it keeps up to the line's bytes in flight queued (here a sender of a
        // window twice the line's, 40 ms of queue): a window of the rate times the lowest round
        // trip got 6% of the line beside it (51 of 904 Mbit/s).
        let mut s = Sim::new(line(100.0, 40, 0.0, 200));
        let other = s.add(Duration::ZERO);
        s.flows[other].fixed = Some(1_000_000);
        s.add(Duration::from_secs(2));
        let m = between(&mut s, 8, 25);
        assert!(m[1] / (m[0] + m[1]) > 0.3, "{m:?}");
    }

    #[test]
    fn a_line_down_for_a_second_is_taken_up_again() {
        let mut s = Sim::new(line(100.0, 80, 0.0, 100));
        s.line.down = Some((s.t0 + Duration::from_secs(5), s.t0 + Duration::from_secs(6)));
        s.add(Duration::ZERO);
        let m = between(&mut s, 9, 20);
        assert!(m[0] > 80.0, "{m:?}");
    }

    /// Delivered bytes of a flow over a time.
    fn delivered_in(s: &mut Sim, i: usize, from: Duration, to: Duration) -> f64 {
        s.run(from);
        let before = s.flows[i].delivered;
        s.run(to);
        (s.flows[i].delivered - before) as f64 * 8.0 / (to - from).as_secs_f64() / 1e6
    }

    #[test]
    fn a_quiet_connection_starts_again_at_its_rate() {
        // 5 s of a download, 15 s of nothing, then a download again: its first acks find the
        // lowest round trip 15 s old. ProbeRTT then (a window of four packets for 200 ms and a
        // round trip) carried 20 Mbit/s of 100 the first 400 ms.
        let mut s = Sim::new(line(100.0, 80, 0.0, 100));
        let i = s.add(Duration::ZERO);
        s.run(Duration::from_secs(5));
        s.switch(i, false);
        s.run(Duration::from_secs(20));
        let before = s.flows[i].probe_rtts;
        s.switch(i, true);
        let m = delivered_in(&mut s, i, Duration::from_secs(20), Duration::from_millis(20_500));
        eprintln!("after 15 s of quiet: {m:.1} Mbit/s the first 500 ms, mode {:?}", s.flows[i].cc.mode);
        assert_eq!(s.flows[i].probe_rtts, before);
        // The first 80 ms bring no acks: 84 at the most.
        assert!(m > 70.0, "{m}");
    }

    #[test]
    fn a_busy_connection_still_probes_the_round_trip() {
        // A queue another keeps comes (a fixed window of 1 MB, 40 ms of queue): no round trip
        // is as low as the lowest again, ProbeRTT every 10 s as before.
        let mut s = Sim::new(line(100.0, 40, 0.0, 200));
        let i = s.add(Duration::ZERO);
        let other = s.add(Duration::from_secs(2));
        s.flows[other].fixed = Some(1_000_000);
        s.run(Duration::from_secs(33));
        let n = s.flows[i].probe_rtts;
        assert!((2..=4).contains(&n), "{n}");
    }

    #[test]
    fn an_app_limited_connection_keeps_its_rate() {
        // 20 Mbit/s to send over a line of 100 at 80 ms: never quiet (200 KB in flight), never
        // the window's limit. Alone its round trips keep the lowest fresh: no ProbeRTT, each
        // second carries what the application has. Beside a queue another keeps, ProbeRTT every
        // 10 s as Linux's BBR, before as now: the second it comes in carries 13 of 20.
        for other in [false, true] {
            let mut s = Sim::new(line(100.0, 80, 0.0, 200));
            let i = s.add(Duration::ZERO);
            s.flows[i].limit = Some(20e6 / 8.0);
            if other {
                let o = s.add(Duration::from_secs(1));
                s.flows[o].fixed = Some(1_500_000);
            }
            s.run(Duration::from_secs(2));
            let mut least = f64::MAX;
            for t in 2..32 {
                least = least.min(delivered_in(&mut s, i, Duration::from_secs(t), Duration::from_secs(t + 1)));
            }
            let n = s.flows[i].probe_rtts;
            eprintln!("app-limited at 20 Mbit/s, beside a queue {other}: least second {least:.1} Mbit/s, ProbeRTT {n} times");
            if other {
                assert!((2..=4).contains(&n) && least > 10.0, "{n} {least}");
            } else {
                assert!(n == 0 && least > 19.5, "{n} {least}");
            }
        }
    }

    /// Numbers fed straight in at their edges: acks of unknown sends, of no
    /// bytes, at the instant of the send, losses with nothing in flight, a huge MTU, a day's
    /// quiet: no overflow (the debug build checks), the window within its bounds.
    #[test]
    fn odd_numbers_do_not_break_it() {
        let t0 = Instant::now();
        let mut cc = Bbr::new(t0, 1200, 12_000);
        cc.end_acks(t0, 0, false);
        cc.lost(0, false);
        cc.lost(1 << 40, false);
        cc.end_acks(t0, 0, true);
        cc.on_sent(t0, 1200, 0);
        cc.acked(t0, t0, 1200, false, Duration::ZERO);
        cc.end_acks(t0, 0, false);
        cc.acked(t0 + Duration::from_millis(1), t0, 0, true, Duration::from_millis(1));
        cc.end_acks(t0 + Duration::from_millis(1), 0, false);
        cc.on_mtu_update(65_000);
        cc.on_mtu_update(1200);
        let mut now = t0;
        for i in 0..200_000u64 {
            now += Duration::from_micros(10);
            cc.on_sent(now, 1200, i);
            cc.acked(now + Duration::from_nanos(1), now, 1200, i % 3 == 0, Duration::from_nanos(1));
            if i % 7 == 0 {
                cc.lost(1200 * (i % 50), i % 997 == 0);
            }
            cc.end_acks(now + Duration::from_nanos(1), (i % 100) * 1200, i % 5 == 0);
            assert!(cc.window() >= cc.min_cwnd(), "{i}: {}", cc.window());
        }
        now += Duration::from_secs(86_400);
        cc.on_sent(now, 1200, 1);
        cc.acked(now + Duration::from_millis(50), now, 1200, false, Duration::from_millis(50));
        cc.end_acks(now + Duration::from_millis(50), 0, false);
        assert!(cc.window() < 1 << 40, "{}", cc.window());
    }

    /// Random loss of 2-5% (a phone's line) is the line's own: the rate stays. Before (a round
    /// that lost 2% capped what is in flight): 39, 25 and 16 Mbit/s of 100 at 2, 3 and 5%.
    #[test]
    fn a_line_that_loses_by_itself_is_kept_full() {
        for loss in [0.02, 0.03, 0.05] {
            let mut s = Sim::new(line(100.0, 80, loss, 200));
            s.add(Duration::ZERO);
            let m = between(&mut s, 5, 25);
            eprintln!("random {:.0}% at 80 ms: {:.1} Mbit/s", loss * 100.0, m[0]);
            assert!(m[0] > 85.0, "{loss} {m:?}");
        }
    }

    /// A shallow buffer still caps it, alone or two (over the phases' starts of four seeds). As
    /// with a flat 2%, but for the shallowest at the shortest round trip (1 ms at 20 ms: 4.9 and
    /// 6.8% dropped then, 6.3 and 8.9 now); two share better at 80 ms (the lesser 23 and 22%
    /// then, 26 and 35 now).
    #[test]
    fn a_shallow_buffer_still_caps_it() {
        for (ms, q) in [(80, 5), (80, 2), (40, 5), (20, 1)] {
            let (mut rate, mut alone, mut share, mut both) = (0.0, 0.0, 0.0, 0.0);
            for seed in 0..4u64 {
                let mut s = Sim::new(line(100.0, ms, 0.0, q));
                s.add(Duration::ZERO);
                s.flows[0].cc.rand = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                rate += between(&mut s, 5, 25)[0] / 4.0;
                let f = &s.flows[0];
                alone += f.dropped as f64 * 100.0 / f.sent as f64 / 4.0;
                let mut s = Sim::new(line(100.0, ms, 0.0, q));
                s.add(Duration::ZERO);
                s.add(Duration::from_secs(2));
                s.flows[0].cc.rand = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                s.flows[1].cc.rand = (!seed).wrapping_mul(0x9E37_79B9_7F4A_7C15);
                let two = between(&mut s, 10, 30);
                share += two[0].min(two[1]) / (two[0] + two[1]) / 4.0;
                let d: u64 = s.flows.iter().map(|f| f.dropped).sum();
                let n: u64 = s.flows.iter().map(|f| f.sent).sum();
                both += d as f64 * 100.0 / n as f64 / 4.0;
            }
            eprintln!("SHALLOW {q} ms buffer at {ms} ms: alone {rate:.1} Mbit/s, {alone:.2}% dropped; two: the lesser {:.0}%, {both:.2}% dropped", share * 100.0);
            assert!(rate > 65.0 && alone < 7.0, "{rate} {alone}");
            assert!(share > 0.2 && both < 10.0, "{share} {both}");
        }
    }

    /// Beside a sender that keeps a queue (a window of 600 KB, the line's 500 KB in flight) on a
    /// line that loses 3%: its share as without loss (30 Mbit/s of 100 with a flat 2%).
    #[test]
    fn a_lossy_line_shared_with_a_queue() {
        let mut s = Sim::new(line(100.0, 40, 0.03, 50));
        let o = s.add(Duration::ZERO);
        s.flows[o].fixed = Some(600_000);
        s.add(Duration::from_secs(2));
        let m = between(&mut s, 8, 25);
        eprintln!("beside a 600 KB window, 3% loss: {:.1} (it) {:.1} (the other) Mbit/s", m[1], m[0]);
        assert!(m[1] > 35.0, "{m:?}");
    }
}
