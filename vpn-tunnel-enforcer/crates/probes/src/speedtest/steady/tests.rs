//! The steady-rate maths against simulated lines: slow start, window-limited streams, a flat
//! line, a climbing line cut by the time box.
use super::*;

const TICK: Duration = Duration::from_millis(100);
const MBIT: f64 = 1_000_000.0;

fn adapt(start: usize, max: usize) -> Adapt {
    Adapt {
        start,
        step: 4,
        max,
        window: Duration::from_secs(1),
        measure: Duration::from_secs(3),
    }
}

/// A simulated line: each stream climbs linearly to `per_stream` Mbit/s over `ramp` after it
/// opened (slow start), the sum is capped at `capacity`. Feeds the ramp every tick, opens the
/// streams it asks for, stops at `Done` or `limit`. Returns the samples and the ramp.
fn simulate(
    adapt: Adapt,
    per_stream: f64,
    capacity: f64,
    ramp: Duration,
    limit: Duration,
) -> (Vec<Sample>, Ramp) {
    let mut ramp_state = Ramp::new(adapt);
    let mut opened: Vec<Duration> = vec![Duration::ZERO; ramp_state.streams()];
    let mut samples = vec![Sample {
        at: Duration::ZERO,
        bytes: 0,
    }];
    let mut bytes = 0.0;
    let mut t = Duration::ZERO;
    while t < limit {
        let rate: f64 = opened
            .iter()
            .map(|o| per_stream * ((t - *o).as_secs_f64() / ramp.as_secs_f64()).min(1.0))
            .sum::<f64>()
            .min(capacity);
        bytes += rate * MBIT / 8.0 * TICK.as_secs_f64();
        t += TICK;
        samples.push(Sample {
            at: t,
            bytes: bytes as u64,
        });
        match ramp_state.tick(&samples) {
            Next::Wait => {}
            Next::Add(n) => opened.extend(std::iter::repeat_n(t, n)),
            Next::Done => break,
        }
    }
    (samples, ramp_state)
}

fn mbit(bps: u64) -> f64 {
    bps as f64 / MBIT
}

fn figure(samples: &[Sample], ramp: &Ramp) -> f64 {
    let end = samples.last().unwrap().at;
    mbit(rate_between(samples, ramp.window_start(end), end).unwrap())
}

/// The ramp-up is left out: a 3 s slow start to 50 Mbit/s reports 50, while the plain average
/// from the first byte (the old figure) reports far less.
#[test]
fn slow_start_is_left_out_of_the_figure() {
    let (samples, ramp) = simulate(
        adapt(4, 4),
        12.5,
        50.0,
        Duration::from_secs(3),
        Duration::from_secs(12),
    );
    assert!(ramp.steady());
    let steady = figure(&samples, &ramp);
    assert!((49.0..=51.0).contains(&steady), "steady {steady}");
    let whole = mbit(rate_between(&samples, Duration::ZERO, samples.last().unwrap().at).unwrap());
    assert!(
        whole < 42.0,
        "the average from the first byte includes the ramp: {whole}"
    );
}

/// Window-limited streams (10 Mbit/s each on a 60 Mbit/s line): 4 streams plateau at 40, four
/// more lift it to 60, four more do not, so the round settles at 12 streams and reports 60.
#[test]
fn streams_are_added_while_they_lift_the_plateau() {
    let (samples, ramp) = simulate(
        adapt(4, 16),
        10.0,
        60.0,
        Duration::from_millis(800),
        Duration::from_secs(20),
    );
    assert_eq!(ramp.streams(), 12);
    assert!(ramp.steady());
    let steady = figure(&samples, &ramp);
    assert!((59.0..=61.0).contains(&steady), "steady {steady}");
}

/// A line the first streams already fill: one probe with more streams, then the steady window;
/// the round ends after it (well before the time box).
#[test]
fn a_full_line_settles_after_one_probe() {
    let limit = Duration::from_secs(20);
    let (samples, ramp) = simulate(adapt(4, 16), 30.0, 20.0, Duration::from_millis(300), limit);
    assert_eq!(ramp.streams(), 8);
    let end = samples.last().unwrap().at;
    assert!(end < Duration::from_secs(9), "ended at {end:?}");
    let steady = figure(&samples, &ramp);
    assert!((19.5..=20.5).contains(&steady), "steady {steady}");
}

/// A round cut while still climbing is judged on its last `measure`, the closest it came.
#[test]
fn a_climbing_round_cut_by_its_time_box_uses_its_tail() {
    let limit = Duration::from_secs(5);
    let (samples, ramp) = simulate(adapt(4, 4), 25.0, 100.0, Duration::from_secs(8), limit);
    assert!(!ramp.steady());
    let end = samples.last().unwrap().at;
    assert_eq!(ramp.window_start(end), end - Duration::from_secs(3));
    let tail = figure(&samples, &ramp);
    let whole = mbit(rate_between(&samples, Duration::ZERO, end).unwrap());
    assert!(tail > whole, "tail {tail} vs whole {whole}");
}

/// Rates between samples interpolate inside a tick; the live rate of a young round runs from
/// its first byte.
#[test]
fn rates_interpolate_and_the_live_rate_starts_at_the_first_byte() {
    let s = |ms: u64, bytes: u64| Sample {
        at: Duration::from_millis(ms),
        bytes,
    };
    let samples = [s(0, 0), s(100, 125_000), s(200, 250_000), s(300, 375_000)];
    // 125 000 B per 100 ms = 10 Mbit/s everywhere, also across tick boundaries.
    let mid = rate_between(
        &samples,
        Duration::from_millis(50),
        Duration::from_millis(250),
    );
    assert_eq!(mid, Some(10_000_000));
    assert_eq!(
        rate_between(
            &samples,
            Duration::from_millis(200),
            Duration::from_millis(200)
        ),
        None
    );
    assert_eq!(live_bps(&samples, Duration::from_secs(1)), 10_000_000);
    assert_eq!(live_bps(&[], Duration::from_secs(1)), 0);
}
