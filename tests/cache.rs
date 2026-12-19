use peyk::cache::{Cache, Entry};
use peyk::dns::{Rr, TYPE_A, must_name};

#[test]
fn cache_round_trip_delete_and_flush() {
    let cache = Cache::new(16, 0);
    let name = must_name("example.test");
    let rr = Rr {
        name: name.clone(),
        typ: TYPE_A,
        class: 1,
        ttl: 60,
        data: vec![192, 0, 2, 1],
        target: None,
    };
    let put = || {
        let entry = Entry::new_positive(vec![rr.clone()], vec![rr.clone()], vec![rr.clone()]);
        cache.put(name.clone(), TYPE_A, entry, 60);
    };
    put();
    let mut hit = cache.get(&name, TYPE_A).unwrap();
    assert_eq!(hit.rrs.len(), 1);
    assert_eq!(hit.rrs[0].name, name);
    assert!((1..=60).contains(&hit.rrs[0].ttl));
    assert_eq!(hit.sigs[0].ttl, hit.rrs[0].ttl);
    assert_eq!(hit.proof[0].ttl, hit.rrs[0].ttl);
    hit.rrs[0].ttl = 1;
    hit.sigs[0].ttl = 2;
    hit.proof[0].ttl = 3;
    assert_eq!(hit.orig.rrs[0].ttl, 60);
    assert_eq!(hit.orig.sigs[0].ttl, 60);
    assert_eq!(hit.orig.proof[0].ttl, 60);
    cache.del(&name, TYPE_A);
    assert!(cache.get(&name, TYPE_A).is_none());
    put();
    assert_eq!(cache.flush(), 1);
    assert!(cache.get(&name, TYPE_A).is_none());
}

#[test]
fn cache_capacity_is_enforced_and_resize_trims() {
    let cache = Cache::new(2, 0);
    for i in 0..8 {
        cache.put(
            must_name(&format!("n{i}.test")),
            TYPE_A,
            Entry::new_positive(vec![], vec![], vec![]),
            60,
        );
        assert!(cache.len() <= 2);
    }
    assert_eq!(cache.len(), 2);
    cache.put(
        must_name("n7.test"),
        TYPE_A,
        Entry::new_positive(vec![], vec![], vec![]),
        60,
    );
    assert_eq!(cache.len(), 2);
    cache.set_max(1);
    assert_eq!(cache.len(), 1);
    cache.set_max(0);
    cache.put(
        must_name("disabled.test"),
        TYPE_A,
        Entry::new_positive(vec![], vec![], vec![]),
        60,
    );
    assert!(cache.is_empty());
}

#[test]
fn cache_is_bounded_by_bytes_as_well_as_entries() {
    let cache = Cache::new(1000, 0);
    for i in 0..300 {
        let name = must_name(&format!("big{i}.test"));
        let rr = Rr {
            name: name.clone(),
            typ: TYPE_A,
            class: 1,
            ttl: 60,
            data: vec![0; 60_000],
            target: None,
        };
        let entry = Entry::new_positive(vec![rr], vec![], vec![]);
        cache.put(name, TYPE_A, entry, 60);
    }
    assert!(!cache.is_empty());
    assert!(
        cache.len() * 60_000 <= 1000 * 1024,
        "{} entries of 60 kB kept",
        cache.len()
    );
}

#[test]
fn purge_drops_only_what_is_past_the_stale_window() {
    for (stale_secs, left) in [(0, 1), (3600, 2)] {
        let cache = Cache::new(16, stale_secs);
        for (name, ttl) in [("old.test", 1), ("new.test", 60)] {
            let entry = Entry::new_positive(vec![], vec![], vec![]);
            cache.put(must_name(name), TYPE_A, entry, ttl);
        }
        std::thread::sleep(std::time::Duration::from_millis(1100));
        cache.purge();
        assert_eq!(cache.len(), left);
        assert!(cache.get(&must_name("new.test"), TYPE_A).is_some());
    }
}

#[test]
fn oversized_set_is_not_cached_and_replaces_the_old_one() {
    let cache = Cache::new(1000, 0);
    let name = must_name("big.test");
    for (size, cached) in [(4, true), (300 << 10, false)] {
        let rr = Rr {
            name: name.clone(),
            typ: TYPE_A,
            class: 1,
            ttl: 60,
            data: vec![0; size],
            target: None,
        };
        let entry = Entry::new_positive(vec![rr], vec![], vec![]);
        cache.put(name.clone(), TYPE_A, entry, 60);
        assert_eq!(cache.get(&name, TYPE_A).is_some(), cached);
    }
}
