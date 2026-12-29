//! The tokens GitHub gave, in memory only, so that the same request does not make a new one each
//! time. A token goes back to the consumer that got it and to no other.

use super::api::{Asked, Issued};
use std::sync::Mutex;

/// The most tokens that are kept.
const CAPACITY: usize = 1000;

#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    pub consumer: String,
    pub app: String,
    pub installation: u64,
    pub asked: Asked,
}

#[derive(Default)]
struct Items {
    list: Vec<(Key, Issued)>,
    /// Counts the clearings, so that a token that was on its way during one is not kept.
    generation: u64,
}

#[derive(Default)]
pub struct Cache(Mutex<Items>);

/// Whether a token still lives at least `least_ms`.
fn lasts(token: &Issued, now_ms: i64, least_ms: i64) -> bool {
    token.expires_ms.saturating_sub(now_ms) >= least_ms
}

impl Cache {
    /// Taken before the App of a new token is read, and given to `insert`.
    pub fn generation(&self) -> u64 {
        self.0.lock().unwrap().generation
    }

    pub fn get(&self, key: &Key, now_ms: i64, least_ms: i64) -> Option<Issued> {
        let items = self.0.lock().unwrap();
        items
            .list
            .iter()
            .find(|(kept, token)| kept == key && lasts(token, now_ms, least_ms))
            .map(|(_, token)| token.copy())
    }

    /// Keeps a token instead of the one of the same key. Those that would no longer be given out
    /// are dropped, and when it is full the one that ends first.
    pub fn insert(&self, generation: u64, key: Key, token: Issued, now_ms: i64, least_ms: i64) {
        let mut items = self.0.lock().unwrap();
        if generation != items.generation {
            return;
        }
        items.list.retain(|(kept, old)| *kept != key && lasts(old, now_ms, least_ms));
        if !lasts(&token, now_ms, least_ms) {
            return;
        }
        if items.list.len() >= CAPACITY {
            let mut first = 0;
            for at in 1..items.list.len() {
                if items.list[at].1.expires_ms < items.list[first].1.expires_ms {
                    first = at;
                }
            }
            items.list.remove(first);
        }
        items.list.push((key, token));
    }

    pub fn forget_token(&self, token: &[u8]) {
        let mut items = self.0.lock().unwrap();
        items.list.retain(|(_, kept)| kept.token.as_bytes() != token);
    }

    pub fn forget_app(&self, app: &str) {
        let mut items = self.0.lock().unwrap();
        items.generation += 1;
        items.list.retain(|(key, _)| key.app != app);
    }

    pub fn forget_all(&self) {
        let mut items = self.0.lock().unwrap();
        items.generation += 1;
        items.list.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use envelope::Secret;

    fn key(consumer: &str) -> Key {
        Key {
            consumer: consumer.to_owned(),
            app: "app".to_owned(),
            installation: 1,
            asked: Asked { repositories: None, permissions: None },
        }
    }

    fn token(expires_ms: i64) -> Issued {
        Issued {
            token: Secret::copy_of(b"t"),
            expires_ms,
            repositories: None,
            permissions: Vec::new(),
        }
    }

    #[test]
    fn the_cache_is_bounded_and_drops_what_no_longer_lasts() {
        let cache = Cache::default();
        for at in 0..CAPACITY + 5 {
            cache.insert(0, key(&at.to_string()), token(1000 + at as i64), 0, 10);
        }
        assert_eq!(cache.0.lock().unwrap().list.len(), CAPACITY);
        // Those that end first made room.
        assert!(cache.get(&key("4"), 0, 10).is_none());
        assert!(cache.get(&key("5"), 0, 10).is_some());
        // The time left is inclusive.
        assert!(cache.get(&key("5"), 995, 10).is_some());
        assert!(cache.get(&key("5"), 996, 10).is_none());
        cache.insert(0, key("new"), token(10_000), 5000, 10);
        assert_eq!(cache.0.lock().unwrap().list.len(), 1);
        // One that would never be given out is not kept.
        cache.insert(0, key("short"), token(5009), 5000, 10);
        assert_eq!(cache.0.lock().unwrap().list.len(), 1);
    }

    #[test]
    fn a_token_that_was_on_its_way_while_the_cache_was_cleared_is_not_kept() {
        let cache = Cache::default();
        for clear in [Cache::forget_all, |cache: &Cache| cache.forget_app("app")] {
            let before = cache.generation();
            clear(&cache);
            cache.insert(before, key("a"), token(1000), 0, 10);
            assert!(cache.get(&key("a"), 0, 10).is_none());
            cache.insert(cache.generation(), key("a"), token(1000), 0, 10);
            assert!(cache.get(&key("a"), 0, 10).is_some());
        }
    }
}
