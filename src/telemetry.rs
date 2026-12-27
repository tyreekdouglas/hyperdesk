//! Zero-subprocess Linux system telemetry reader (/proc/stat, /proc/meminfo, /proc/net/dev, /proc/loadavg).

use crate::protocol::TelemetrySnapshot;
use std::fs;
use std::time::Instant;

pub struct TelemetryCollector {
    prev_cpu_total: u64,
    prev_cpu_idle: u64,
    prev_net_rx: u64,
    prev_net_tx: u64,
    prev_time: Instant,
}

impl TelemetryCollector {
    pub fn new() -> Self {
        let (total, idle) = read_cpu_times();
        let (rx, tx) = read_net_bytes();
        Self {
            prev_cpu_total: total,
            prev_cpu_idle: idle,
            prev_net_rx: rx,
            prev_net_tx: tx,
            prev_time: Instant::now(),
        }
    }

    pub fn sample(&mut self, fps: f32, bandwidth_kbps: f32, dirty_tiles: usize) -> TelemetrySnapshot {
        let now = Instant::now();
        let dt = now.duration_since(self.prev_time).as_secs_f32().max(0.05);
        self.prev_time = now;

        let (total, idle) = read_cpu_times();
        let d_total = total.saturating_sub(self.prev_cpu_total);
        let d_idle = idle.saturating_sub(self.prev_cpu_idle);
        self.prev_cpu_total = total;
        self.prev_cpu_idle = idle;

        let cpu_percent = if d_total > 0 {
            ((d_total.saturating_sub(d_idle)) as f32 / d_total as f32) * 100.0
        } else {
            0.0
        };

        let (rx, tx) = read_net_bytes();
        let d_rx = rx.saturating_sub(self.prev_net_rx);
        let d_tx = tx.saturating_sub(self.prev_net_tx);
        self.prev_net_rx = rx;
        self.prev_net_tx = tx;

        let net_rx_kbps = (d_rx as f32 / 1024.0) / dt;
        let net_tx_kbps = (d_tx as f32 / 1024.0) / dt;

        let (mem_used_mb, mem_total_mb) = read_mem_mb();
        let load_avg = read_loadavg();

        TelemetrySnapshot {
            cpu_percent,
            mem_used_mb,
            mem_total_mb,
            net_rx_kbps,
            net_tx_kbps,
            load_avg,
            fps,
            bandwidth_kbps,
            dirty_tiles,
        }
    }
}

fn read_cpu_times() -> (u64, u64) {
    let Ok(s) = fs::read_to_string("/proc/stat") else {
        return (0, 0);
    };
    let Some(line) = s.lines().next() else {
        return (0, 0);
    };
    let nums: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|x| x.parse::<u64>().ok())
        .collect();
    if nums.len() < 4 {
        return (0, 0);
    }
    let total: u64 = nums.iter().sum();
    let idle = nums[3] + nums.get(4).copied().unwrap_or(0);
    (total, idle)
}

fn read_mem_mb() -> (u64, u64) {
    let Ok(s) = fs::read_to_string("/proc/meminfo") else {
        return (0, 0);
    };
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    for line in s.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            avail_kb = rest.split_whitespace().next().and_then(|v| v.parse().ok()).unwrap_or(0);
        }
    }
    let used_mb = total_kb.saturating_sub(avail_kb) / 1024;
    let total_mb = total_kb / 1024;
    (used_mb, total_mb)
}

fn read_net_bytes() -> (u64, u64) {
    let Ok(s) = fs::read_to_string("/proc/net/dev") else {
        return (0, 0);
    };
    let mut rx = 0u64;
    let mut tx = 0u64;
    for line in s.lines().skip(2) {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() != 2 {
            continue;
        }
        let iface = parts[0].trim();
        if iface == "lo" {
            continue;
        }
        let cols: Vec<u64> = parts[1]
            .split_whitespace()
            .filter_map(|x| x.parse().ok())
            .collect();
        if cols.len() >= 9 {
            rx += cols[0];
            tx += cols[8];
        }
    }
    (rx, tx)
}

fn read_loadavg() -> [f32; 3] {
    let Ok(s) = fs::read_to_string("/proc/loadavg") else {
        return [0.0, 0.0, 0.0];
    };
    let cols: Vec<f32> = s
        .split_whitespace()
        .take(3)
        .filter_map(|x| x.parse().ok())
        .collect();
    if cols.len() == 3 {
        [cols[0], cols[1], cols[2]]
    } else {
        [0.0, 0.0, 0.0]
    }
}
