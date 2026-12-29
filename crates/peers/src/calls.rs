// How often others may call. Each call costs this node a handshake, about 2 ms, whatever comes
// of it. So calls are limited in time, over TCP and QUIC together and before any key is used:
// for each address, for each network, and for all. A call that is turned down costs hardly
// anything, and doesn't count.
//
// The numbers for one address are those of go-libp2p.

use crate::area::{Area, is_loopback, is_of_internet};

/// `burst` at once, and then one more after each `pause`, in milliseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rate {
    pub burst: u64,
    pub pause: u64,
}

impl Rate {
    /// When the whole burst can come again after one more at `now`, if there is room for that
    /// one. `free` is when it can come again without it.
    fn after(self, free: u64, now: u64) -> Option<u64> {
        let next = free.max(now).saturating_add(self.pause);
        let last = now.saturating_add(self.burst.saturating_mul(self.pause));
        if next > last { None } else { Some(next) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CallLimits {
    /// For one address of IPv4 or one /64 of IPv6. Honest nodes dial the same one again after
    /// ten seconds at the earliest, so this is enough for dozens of them behind one address.
    pub one: Rate,
    /// For a /24 or a /48. A private address has this limit instead of the one above, since
    /// there can be everybody behind it.
    pub network: Rate,
    /// For all. That many handshakes take a tenth of a core's time.
    pub all: Rate,
    /// So many of the last burst are only for addresses that haven't called lately.
    pub kept: u64,
    /// Whether programs on this machine only have the limit for all.
    pub trusts_loopback: bool,
}

impl CallLimits {
    pub const USUAL: CallLimits = CallLimits {
        one: Rate {
            burst: 16,
            pause: 5000,
        },
        network: Rate {
            burst: 64,
            pause: 500,
        },
        all: Rate {
            burst: 128,
            pause: 20,
        },
        kept: 32,
        trusts_loopback: true,
    };
}

/// What an area has used up.
#[derive(Clone, Copy)]
struct Used {
    area: Area,
    /// When its whole burst can come again.
    free: u64,
    /// Until when one more call from there has to prove its address first.
    doubted: u64,
}

/// Who has called lately. Only calls that were taken are remembered, and for a short time, so
/// there are never many.
pub struct Calls {
    limits: CallLimits,
    used: Vec<Used>,
    /// When the whole burst of all can come again.
    free: u64,
}

impl Calls {
    pub fn new(limits: CallLimits) -> Calls {
        Calls {
            limits,
            used: Vec::new(),
            free: 0,
        }
    }

    /// How many areas are remembered.
    pub fn len(&self) -> usize {
        self.used.len()
    }

    pub fn is_empty(&self) -> bool {
        self.used.is_empty()
    }

    fn get(&self, area: Area) -> Used {
        for used in &self.used {
            if used.area == area {
                return *used;
            }
        }
        Used {
            area,
            free: 0,
            doubted: 0,
        }
    }

    fn set(&mut self, new: Used) {
        for used in self.used.iter_mut() {
            if used.area == new.area {
                *used = new;
                return;
            }
        }
        self.used.push(new);
    }

    /// The limits that an address has: for its own area, and for its network.
    fn limits_of(&self, ip: &[u8]) -> Vec<(Area, Rate)> {
        let limits = &self.limits;
        if limits.trusts_loopback && is_loopback(ip) {
            Vec::new()
        } else if is_of_internet(ip) || is_loopback(ip) {
            vec![
                (Area::one(ip), limits.one),
                (Area::network(ip), limits.network),
            ]
        } else {
            vec![(Area::one(ip), limits.network)]
        }
    }

    /// When all have their whole burst again after one more call, if there is room for it.
    /// `kept` places have to stay free for others.
    fn after(&self, kept: u64, now: u64) -> Option<u64> {
        let all = Rate {
            burst: self.limits.all.burst.saturating_sub(kept),
            pause: self.limits.all.pause,
        };
        all.after(self.free, now)
    }

    /// Whether a call from an address would be taken at `now`, in milliseconds.
    pub fn allows(&self, ip: &[u8], now: u64) -> bool {
        let mut kept = 0;
        for (area, rate) in self.limits_of(ip) {
            let free = self.get(area).free;
            if rate.after(free, now).is_none() {
                return false;
            }
            if free > now && area == Area::one(ip) {
                kept = self.limits.kept;
            }
        }
        self.after(kept, now).is_some()
    }

    /// Counts a call that surely comes from this address. If the answer is no, nothing more
    /// should be done for it.
    pub fn takes(&mut self, ip: &[u8], now: u64) -> bool {
        if !self.allows(ip, now) {
            return false;
        }
        self.count(ip, now);
        self.count_for_all(now);
        true
    }

    /// Whether a call can be taken that says to come from this address, but didn't prove it.
    /// Anybody can say so. So such calls leave half of the burst to others, and there is only
    /// one from each address, until that one has proved itself or some time has passed.
    pub fn trusts(&self, ip: &[u8], now: u64) -> bool {
        for (area, _) in self.limits_of(ip) {
            let used = self.get(area);
            if area == Area::one(ip) && (used.free > now || used.doubted > now) {
                return false;
            }
        }
        self.after(self.limits.all.burst / 2, now).is_some()
    }

    /// Counts such a call. The address may be somebody else's, so it doesn't count against it.
    pub fn trust(&mut self, ip: &[u8], now: u64) {
        self.forget(now);
        for (area, _) in self.limits_of(ip) {
            if area == Area::one(ip) {
                let mut used = self.get(area);
                used.doubted = now.saturating_add(self.limits.one.pause);
                self.set(used);
            }
        }
        self.count_for_all(now);
    }

    /// Such a call has proved that it does come from its address, so now it counts there, too.
    pub fn count(&mut self, ip: &[u8], now: u64) {
        self.forget(now);
        for (area, rate) in self.limits_of(ip) {
            let mut used = self.get(area);
            if let Some(free) = rate.after(used.free, now) {
                used.free = free;
                self.set(used);
            }
        }
    }

    fn count_for_all(&mut self, now: u64) {
        if let Some(free) = self.after(0, now) {
            self.free = free;
        }
    }

    /// Forgets those who haven't called lately.
    fn forget(&mut self, now: u64) {
        self.used
            .retain(|used| used.free > now || used.doubted > now);
    }
}
