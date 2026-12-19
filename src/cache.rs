use crate::dns::{DnsName, Rr};
use crate::dnssec::Verdict;
use arc_swap::ArcSwapOption;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub const STALE_TTL: u32 = 30;
/// Memory allowed per configured entry, on average. A cache is full when it
/// reaches its entry count or this many bytes for each of them.
pub const BYTES_PER_ENTRY: usize = 1024;
/// Smallest byte limit, so that a tiny cache can still hold a large set.
pub const MIN_CACHE_BYTES: usize = 1 << 20;
/// Larger record sets are answered but not cached.
pub const MAX_ENTRY_BYTES: usize = 256 << 10;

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

    /// Approximate memory use, for the byte limit.
    fn bytes(&self) -> usize {
        let records = self.rrs.iter().chain(&self.sigs).chain(&self.proof);
        size_of::<Self>()
            + records
                .map(|x| {
                    size_of::<Rr>()
                        + x.name.len()
                        + x.data.len()
                        + x.target.as_ref().map_or(0, DnsName::len)
                })
                .sum::<usize>()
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

#[derive(Default)]
struct Store {
    map: HashMap<CacheKey, (Arc<Entry>, usize)>,
    bytes: usize,
}

impl Store {
    fn insert(&mut self, key: CacheKey, e: Arc<Entry>, bytes: usize) {
        self.remove(&key);
        self.bytes += bytes;
        self.map.insert(key, (e, bytes));
    }

    fn remove(&mut self, key: &CacheKey) {
        if let Some((_, bytes)) = self.map.remove(key) {
            self.bytes -= bytes;
        }
    }

    /// Makes room until at most `max` entries and `max_bytes` bytes are left.
    /// `dead` is the expiry time up to which entries are of no use any more.
    fn shrink(&mut self, max: usize, max_bytes: usize, dead: i64) {
        while self.map.len() > max || self.bytes > max_bytes {
            // Prefer an expired entry, but always make room.
            let victim = self
                .map
                .iter()
                .take(256)
                .find(|(_, (e, _))| e.exp <= dead)
                .map(|(k, _)| k)
                .or_else(|| self.map.keys().next())
                .cloned();
            let Some(victim) = victim else {
                return;
            };
            self.remove(&victim);
        }
    }
}

fn byte_limit(max: usize) -> usize {
    max.saturating_mul(BYTES_PER_ENTRY).max(MIN_CACHE_BYTES)
}

pub struct Cache {
    m: RwLock<Store>,
    max: AtomicUsize,
    pub stale_secs: i64,
}

impl Cache {
    pub fn new(max: usize, stale_secs: i64) -> Self {
        Self {
            m: RwLock::new(Store::default()),
            max: AtomicUsize::new(max),
            stale_secs,
        }
    }

    fn entry(&self, n: &DnsName, t: u16) -> Option<Arc<Entry>> {
        let key = CacheKey {
            name: n.clone(),
            typ: t,
        };
        let guard = self.m.read().unwrap();
        guard.map.get(&key).map(|(e, _)| Arc::clone(e))
    }

    /// The entry itself if it has not expired, without copying its records.
    pub fn peek(&self, n: &DnsName, t: u16) -> Option<Arc<Entry>> {
        self.entry(n, t).filter(|e| e.exp > unix_now())
    }

    pub fn get(&self, n: &DnsName, t: u16) -> Option<CachedEntry> {
        let e = self.entry(n, t)?;
        let left = e.exp - unix_now();
        if left <= 0 {
            return None;
        }
        Some(e.copy_out(left as u32))
    }

    pub fn get_stale(&self, n: &DnsName, t: u16) -> Option<CachedEntry> {
        let e = self.entry(n, t)?;
        if e.exp + self.stale_secs <= unix_now() {
            return None;
        }
        Some(e.copy_out(STALE_TTL))
    }

    pub fn nearly_expired(&self, n: &DnsName, t: u16) -> bool {
        let Some(e) = self.entry(n, t) else {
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
        let key = CacheKey { name: n, typ: t };
        let bytes = size_of::<CacheKey>() + key.name.len() + entry.bytes();

        let mut guard = self.m.write().unwrap();
        let max = self.max.load(Ordering::Relaxed);
        if max == 0 {
            return;
        }
        guard.remove(&key);
        if bytes > MAX_ENTRY_BYTES {
            return;
        }
        guard.shrink(max - 1, byte_limit(max) - bytes, now - self.stale_secs);
        guard.insert(key, Arc::new(entry), bytes);
    }

    /// Lets the entry `e`, if it is still the cached one, live `secs` more
    /// seconds at most.
    pub fn shorten(&self, n: &DnsName, t: u16, e: &Arc<Entry>, secs: u32) {
        let exp = unix_now() + (secs as i64);
        if e.exp <= exp {
            return;
        }
        let key = CacheKey {
            name: n.clone(),
            typ: t,
        };
        let mut guard = self.m.write().unwrap();
        if let Some((cur, _)) = guard.map.get_mut(&key)
            && Arc::ptr_eq(cur, e)
        {
            *cur = Arc::new(Entry {
                rrs: e.rrs.clone(),
                exp,
                ttl: secs,
                pf: AtomicBool::new(false),
                neg: e.neg,
                rcode: e.rcode,
                sigs: e.sigs.clone(),
                proof: e.proof.clone(),
                memo: ArcSwapOption::new(e.memo.load_full()),
            });
        }
    }

    /// Drops what is too old to be served even as a stale answer.
    pub fn purge(&self) {
        let dead = unix_now() - self.stale_secs;
        let mut guard = self.m.write().unwrap();
        let mut freed = 0;
        guard.map.retain(|_, (e, bytes)| {
            let keep = e.exp > dead;
            if !keep {
                freed += *bytes;
            }
            keep
        });
        guard.bytes -= freed;
    }

    pub fn del(&self, n: &DnsName, t: u16) {
        self.m.write().unwrap().remove(&CacheKey {
            name: n.clone(),
            typ: t,
        });
    }

    pub fn set_max(&self, n: usize) {
        let mut guard = self.m.write().unwrap();
        self.max.store(n, Ordering::Relaxed);
        guard.shrink(n, byte_limit(n), unix_now() - self.stale_secs);
    }

    pub fn flush(&self) -> usize {
        std::mem::take(&mut *self.m.write().unwrap()).map.len()
    }

    pub fn len(&self) -> usize {
        self.m.read().unwrap().map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
