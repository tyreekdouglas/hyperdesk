//! HMAC-SHA256 challenge-response authentication & brute-force rate limiter.

use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

type HmacSha256 = Hmac<Sha256>;

pub fn generate_nonce() -> String {
    let bytes: [u8; 24] = rand::thread_rng().gen();
    hex_encode(&bytes)
}

pub fn generate_pin() -> String {
    let num: u32 = rand::thread_rng().gen_range(100_000..=999_999);
    format!("{}", num)
}

pub fn generate_device_id() -> String {
    let a: u32 = rand::thread_rng().gen_range(100..=999);
    let b: u32 = rand::thread_rng().gen_range(100..=999);
    let c: u32 = rand::thread_rng().gen_range(100..=999);
    format!("{}-{}-{}", a, b, c)
}

pub fn verify_hmac_response(secret: &str, nonce: &str, client_hex: &str) -> bool {
    let mut hasher = Sha256::new();
    hasher.update(secret.as_bytes());
    let key = hasher.finalize();

    let Ok(mut mac) = HmacSha256::new_from_slice(&key) else {
        return false;
    };
    mac.update(nonce.as_bytes());
    let expected = mac.finalize().into_bytes();
    let expected_hex = hex_encode(&expected);

    constant_time_eq(expected_hex.as_bytes(), client_hex.trim().to_lowercase().as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

pub struct RateLimiter {
    attempts: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        Self {
            attempts: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        let Ok(mut map) = self.attempts.lock() else {
            return false;
        };
        if let Some((count, last)) = map.get(&ip) {
            if *count >= 5 && last.elapsed() < Duration::from_secs(30) {
                return true;
            }
            if last.elapsed() >= Duration::from_secs(30) {
                map.remove(&ip);
            }
        }
        false
    }

    pub fn record_failure(&self, ip: IpAddr) {
        if let Ok(mut map) = self.attempts.lock() {
            let entry = map.entry(ip).or_insert((0, Instant::now()));
            if entry.1.elapsed() >= Duration::from_secs(30) {
                *entry = (1, Instant::now());
            } else {
                entry.0 += 1;
                entry.1 = Instant::now();
            }
        }
    }

    pub fn record_success(&self, ip: IpAddr) {
        if let Ok(mut map) = self.attempts.lock() {
            map.remove(&ip);
        }
    }
}
