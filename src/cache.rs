use crate::dns::{DnsName, Rr};
use crate::dnssec::Verdict;
use arc_swap::ArcSwapOption;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STALE_TTL: u32 = 30;

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct CacheKey {
    pub name: DnsName,
    pub typ: u16,
}

#[derive(Clone, Debug)]
pub struct VerdictMemo {
    pub verdict: Verdict,
    pub exp: i64,
    pub epoch: u64,
}

#[derive(Debug)]
pub struct Entry {
    pub rrs: Vec<Rr>,
    pub exp: i64,
    pub ttl: u32,
    pub pf: AtomicBool,
    pub neg: bool,
    pub rcode: u16,
    pub sigs: Vec<Rr>,
    pub proof: Vec<Rr>,
    pub memo: ArcSwapOption<VerdictMemo>,
}

#[derive(Clone, Debug)]
pub struct CachedEntry {
    pub rrs: Vec<Rr>,
    pub sigs: Vec<Rr>,
    pub proof: Vec<Rr>,
    pub neg: bool,
    pub rcode: u16,
    pub orig: Arc<Entry>,
}

impl Entry {
    pub fn new_positive(rrs: Vec<Rr>, sigs: Vec<Rr>, proof: Vec<Rr>) -> Self {
        Self {
            rrs,
            exp: 0,
            ttl: 0,
            pf: AtomicBool::new(false),
            neg: false,
            rcode: 0,
            sigs,
            proof,
            memo: ArcSwapOption::empty(),
        }
    }

    pub fn new_negative(rrs: Vec<Rr>, rcode: u16, proof: Vec<Rr>) -> Self {
        Self {
            rrs,
            exp: 0,
            ttl: 0,
            pf: AtomicBool::new(false),
            neg: true,
            rcode,
            sigs: Vec::new(),
            proof,
            memo: ArcSwapOption::empty(),
        }
    }

    pub fn copy_out(self: &Arc<Self>, ttl: u32) -> CachedEntry {
        let with_ttl = |records: &[Rr]| {
            let mut records = records.to_vec();
            for record in &mut records {
                record.ttl = ttl;
            }
            records
        };
        CachedEntry {
            rrs: with_ttl(&self.rrs),
            sigs: with_ttl(&self.sigs),
            proof: with_ttl(&self.proof),
            neg: self.neg,
            rcode: self.rcode,
            orig: Arc::clone(self),
        }
    }
}

pub struct Cache {
    m: RwLock<HashMap<CacheKey, Arc<Entry>>>,
    max: AtomicUsize,
    pub stale_secs: i64,
}

impl Cache {
    pub fn new(max: usize, stale_secs: i64) -> Self {
        Self {
            m: RwLock::new(HashMap::new()),
            max: AtomicUsize::new(max),
            stale_secs,
        }
    }

    pub fn get(&self, n: &DnsName, t: u16) -> Option<CachedEntry> {
        let key = CacheKey {
            name: n.clone(),
            typ: t,
        };
        let e = {
            let guard = self.m.read().unwrap();
            guard.get(&key).cloned()
        }?;
        let left = e.exp - unix_now();
        if left <= 0 {
            return None;
        }
        Some(e.copy_out(left as u32))
    }

    pub fn get_stale(&self, n: &DnsName, t: u16) -> Option<CachedEntry> {
        let key = CacheKey {
            name: n.clone(),
            typ: t,
        };
        let e = {
            let guard = self.m.read().unwrap();
            guard.get(&key).cloned()
        }?;
        if e.exp + self.stale_secs <= unix_now() {
            return None;
        }
        Some(e.copy_out(STALE_TTL))
    }

    pub fn nearly_expired(&self, n: &DnsName, t: u16) -> bool {
        let key = CacheKey {
            name: n.clone(),
            typ: t,
        };
        let e = {
            let guard = self.m.read().unwrap();
            guard.get(&key).cloned()
        };
        let Some(e) = e else {
            return false;
        };
        if e.neg || e.ttl < 10 {
            return false;
        }
        let left = e.exp - unix_now();
        left > 0
            && left * 10 < (e.ttl as i64)
            && e.pf
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
    }

    pub fn put(&self, n: DnsName, t: u16, mut entry: Entry, ttl: u32) {
        if ttl == 0 {
            return;
        }
        let now = unix_now();
        entry.exp = now + (ttl as i64);
        entry.ttl = ttl;
        let arc_entry = Arc::new(entry);

        let mut guard = self.m.write().unwrap();
        let max = self.max.load(Ordering::Relaxed);
        if max == 0 {
            return;
        }
        let key = CacheKey { name: n, typ: t };
        if guard.len() >= max && !guard.contains_key(&key) {
            // Prefer an expired entry, but always make room for a new key.
            let victim = guard
                .iter()
                .take(256)
                .find(|(_, v)| v.exp + self.stale_secs <= now)
                .map(|(k, _)| k)
                .or_else(|| guard.keys().next())
                .cloned();
            if let Some(victim) = victim {
                guard.remove(&victim);
            }
        }
        guard.insert(key, arc_entry);
    }

    pub fn del(&self, n: &DnsName, t: u16) {
        let mut guard = self.m.write().unwrap();
        guard.remove(&CacheKey {
            name: n.clone(),
            typ: t,
        });
    }

    pub fn set_max(&self, n: usize) {
        let mut guard = self.m.write().unwrap();
        self.max.store(n, Ordering::Relaxed);
        let excess = guard.len().saturating_sub(n);
        let victims: Vec<_> = guard.keys().take(excess).cloned().collect();
        for key in victims {
            guard.remove(&key);
        }
    }

    pub fn flush(&self) -> usize {
        let mut guard = self.m.write().unwrap();
        let n = guard.len();
        guard.clear();
        n
    }

    pub fn len(&self) -> usize {
        self.m.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
