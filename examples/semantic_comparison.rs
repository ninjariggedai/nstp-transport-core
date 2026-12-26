use nstp_transport_core::{
    frame_flags, Frame, FrameCodec, NetworkEmulator, NetworkProfile, NetworkSimulator, Transmission,
};

#[derive(Debug)]
struct ResultRow {
    label: &'static str,
    attempted: u64,
    delivered: u64,
    dropped: u64,
    mean_latency_ms: f64,
    p95_latency_ms: u64,
}

fn run(label: &'static str, flags: u8, seed: u64) -> ResultRow {
    const FRAMES: u64 = 2_000;
    let profile = NetworkProfile::new(50, 30, None).expect("valid profile");
    let simulator = NetworkSimulator::new(profile, seed);
    let mut link = NetworkEmulator::new(simulator, 256);
    let mut latencies = Vec::with_capacity(FRAMES as usize);
    for sequence in 0..FRAMES {
        let now_ms = sequence;
        let frame = Frame {
            flags,
            sequence,
            timestamp_micros: now_ms * 1_000,
            payload: vec![0x5a; 48],
        };
        let bytes = FrameCodec::encode(&frame).expect("encode frame");
        match link.send(now_ms, bytes) {
            Ok(Transmission::Scheduled { .. }) | Ok(Transmission::Dropped(_)) => {}
            Err(error) => panic!("bounded harness queue unexpectedly full: {error:?}"),
        }
        for delivery in link.poll_due(now_ms) {
            let decoded = FrameCodec::decode(&delivery.payload).expect("decode delivered frame");
            let sent_at_ms = decoded.timestamp_micros / 1_000;
            latencies.push(delivery.delivered_at.saturating_sub(sent_at_ms));
        }
    }
    for delivery in link.poll_due(u64::MAX) {
        let decoded = FrameCodec::decode(&delivery.payload).expect("decode final frame");
        let sent_at_ms = decoded.timestamp_micros / 1_000;
        latencies.push(delivery.delivered_at.saturating_sub(sent_at_ms));
    }
    latencies.sort_unstable();
    let stats = link.stats();
    let mean_latency_ms = if latencies.is_empty() {
        0.0
    } else {
        latencies.iter().sum::<u64>() as f64 / latencies.len() as f64
    };
    let p95_latency_ms = if latencies.is_empty() {
        0
    } else {
        latencies[((latencies.len() - 1) * 95) / 100]
    };
    ResultRow {
        label,
        attempted: stats.attempted,
        delivered: stats.delivered,
        dropped: stats.dropped_random + stats.dropped_blackout,
        mean_latency_ms,
        p95_latency_ms,
    }
}

fn main() {
    // Each class gets a fresh simulator with the exact same profile and seed.
    let classical = run("classical", 0, 0x4e53_5450);
    let semantic = run("semantic", frame_flags::SEMANTIC, 0x4e53_5450);
    println!("seeded impairment comparison (simulation only)");
    println!("class      attempted delivered dropped mean_ms p95_ms");
    for row in [classical, semantic] {
        println!(
            "{:<10} {:>9} {:>9} {:>7} {:>7.2} {:>6}",
            row.label,
            row.attempted,
            row.delivered,
            row.dropped,
            row.mean_latency_ms,
            row.p95_latency_ms
        );
    }
    println!("Note: this compares transport impairment only; it does not model codec quality or semantic utility.");
}
