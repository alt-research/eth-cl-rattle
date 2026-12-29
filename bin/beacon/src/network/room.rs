// How the memory for what waits, and the places for connections, are shared out among other
// nodes. All that is decided here depends on numbers alone.

use super::Network;
use super::call::Call;
use crate::network::Event;
use crate::serve::MOST_BYTES;
use peers::{Area, Fault, is_of_internet};
use reqresp::Protocol;

const MIB: usize = 1024 * 1024;

/// How many bytes of answers may wait for one node: four of the longest ones. A node asks for two
/// at a time of each kind, and most are shorter. go-libp2p lets a connection's streams have as
/// many.
const ANSWERS_FOR_ONE: usize = 64 * MIB;

/// How many bytes the answers of all nodes may have together, with all else that waits. When half
/// of it is taken, each node may have less.
const ANSWERS_FOR_ALL: usize = 512 * MIB;

/// A node for which nothing waits gets this much in any case.
const LEAST_ANSWER: usize = MIB;

/// So little doesn't count as an answer that waits. Over TCP, some gossip is always on its way, and
/// over QUIC the last bytes of an answer that a node has already read.
const LITTLE: usize = 256 * 1024;

/// A node for which more bytes wait has to go: answers, and the 32 MiB that gossip may have.
pub const MOST_FOR_ONE: usize = 96 * MIB;

/// With more bytes than this for all nodes, those that keep the most have to go. This is twice
/// what answers may have, since a long block goes out to all nodes at once.
pub const MOST_FOR_ALL: usize = 1024 * MIB;

/// How many bytes all RPCs of gossip may have together that have begun and aren't whole. The
/// longest one has 12 MB, but even that is here within a second or two.
pub const MOST_UNFINISHED: usize = 128 * MIB;

/// How many answers of a kind may be prepared or wait for a node at once, as
/// `MAX_CONCURRENT_REQUESTS` in the specs.
pub const MOST_ANSWERS: usize = 2;

/// How many connections may be here from one address of the internet, as in go-libp2p. With more,
/// gossipsub holds it against the nodes there.
const FROM_ONE: usize = 8;

/// How many of the connections that others open may come from one network of the internet, a /24 or
/// a /48: a fourth of the target, but this many at least. Honest nodes that rent their machines
/// share some, but hardly ever more than a few in one. go-libp2p has 64 for a /48.
const LEAST_NEAR: usize = 16;

pub fn most_near(target: usize) -> usize {
    (target / 4).max(LEAST_NEAR)
}

/// How many connections may be here on which nobody has said yet who they are. go-libp2p lets as
/// many come in at a time. Honest nodes need less than a second for it.
const UNPROVED: usize = 32;

/// How many bytes an answer to a node may have, if it may be prepared now: `mine` wait for that
/// node in its answers, and `all` for all nodes.
pub fn for_answer(mine: usize, all: usize) -> Option<usize> {
    // As long as many wait for little, each may have the most. The more is taken, the less one
    // node may have of the rest, so that some is always left for others.
    let share = (ANSWERS_FOR_ALL.saturating_sub(all) / 4).min(ANSWERS_FOR_ONE);
    if mine <= LITTLE {
        return Some(share.clamp(LEAST_ANSWER, MOST_BYTES));
    }
    if mine.saturating_add(MOST_BYTES) <= share {
        return Some(MOST_BYTES);
    }
    None
}

/// A connection that another node has opened.
pub struct Caller<'a> {
    /// Its place among all connections.
    pub place: usize,
    pub ip: &'a [u8],
    /// Whether it has said who it is.
    pub is_proved: bool,
}

/// What happens to one more connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entry {
    Free,
    /// The connection at this place has to go for it.
    Instead(usize),
    Refused,
}

/// Decides about a connection that comes from `ip`, while there are these others, the oldest
/// first. No address has more than its part, no network of the internet has more than `near`, and
/// none can fill the places of those that haven't said who they are, as the address with the most
/// makes room.
pub fn entry(ip: &[u8], callers: &[Caller], near: usize) -> Entry {
    let (from, network) = (Area::one(ip), Area::network(ip));
    let mut same = 0usize;
    let mut oldest = None;
    let mut neighbors = 0usize;
    let mut oldest_near = None;
    let mut unproved = Vec::new();
    for caller in callers {
        let is_same = Area::one(caller.ip) == from;
        let is_near = Area::network(caller.ip) == network;
        if is_near {
            neighbors = neighbors.saturating_add(1);
        }
        if is_same {
            same = same.saturating_add(1);
        }
        if !caller.is_proved {
            unproved.push(caller);
            if is_same && oldest.is_none() {
                oldest = Some(caller.place);
            }
            if is_near && oldest_near.is_none() {
                oldest_near = Some(caller.place);
            }
        }
    }
    if is_of_internet(ip) && same >= FROM_ONE {
        return match oldest {
            Some(place) => Entry::Instead(place),
            None => Entry::Refused,
        };
    }
    if is_of_internet(ip) && neighbors >= near {
        return match oldest_near {
            Some(place) => Entry::Instead(place),
            None => Entry::Refused,
        };
    }
    if unproved.len() < UNPROVED {
        return Entry::Free;
    }
    let mut chosen = Entry::Refused;
    let mut most = 0usize;
    for caller in &unproved {
        let at = Area::one(caller.ip);
        // The new one counts too.
        let mut count = if at == from { 1usize } else { 0 };
        for other in &unproved {
            if Area::one(other.ip) == at {
                count = count.saturating_add(1);
            }
        }
        if count > most {
            most = count;
            chosen = Entry::Instead(caller.place);
        }
    }
    chosen
}

/// Which connections have to go so that the others together keep no more bytes than `most`. Each
/// one here is a number of bytes and a place, and the first ones go first.
pub fn surplus(kept: &[(usize, usize)], most: usize) -> Vec<usize> {
    let mut all = 0usize;
    for (bytes, _) in kept {
        all = all.saturating_add(*bytes);
    }
    let mut going = Vec::new();
    for (bytes, place) in kept {
        if all > most {
            all = all.saturating_sub(*bytes);
            going.push(*place);
        }
    }
    going
}

/// How long a request waits before this looks again whether there is room for its answer, in
/// milliseconds.
const AGAIN: u64 = 20;

/// An answer that the chain prepares.
pub struct Prepared {
    pub stream: u32,
    pub protocol: Protocol,
    /// How many bytes it has at most, but for its last chunk.
    pub most: usize,
}

impl Call {
    /// Whether another node has opened this connection and hasn't said who it is yet.
    fn is_unproved(&self) -> bool {
        self.dialed.is_none() && self.name.is_none()
    }

    /// How many bytes the chain's answers may still bring.
    fn prepared(&self) -> usize {
        let mut bytes = 0usize;
        for answer in &self.preparing {
            bytes = bytes.saturating_add(answer.most);
        }
        bytes
    }

    /// How many bytes are kept for the other node, or will be soon.
    fn keeps(&self) -> usize {
        let waits = self.link.waits().saturating_add(self.on_the_way());
        waits.saturating_add(self.prepared())
    }

    /// The same without gossip that isn't on its way to the socket yet.
    fn keeps_of_answers(&self) -> usize {
        let waits = self.link.answers_wait().saturating_add(self.on_the_way());
        waits.saturating_add(self.prepared())
    }

    /// How many answers of a kind are prepared, or mostly not taken yet.
    fn answers(&self, protocol: Protocol) -> usize {
        let mut count = self.link.answers(protocol, LITTLE);
        for answer in &self.preparing {
            if answer.protocol == protocol {
                count = count.saturating_add(1);
            }
        }
        count
    }
}

impl Network {
    /// How many connections there are without those that others opened and on which they haven't
    /// said who they are.
    pub(super) fn proved(&self) -> usize {
        let mut count = 0usize;
        for call in &self.calls {
            if !call.is_unproved() {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// How many nodes are here, for deciding whether to dial more: those that this node dials,
    /// and those that have said what they have. Others that only opened a connection don't stop
    /// it from dialing.
    pub(super) fn here(&self) -> usize {
        let mut count = 0usize;
        for call in &self.calls {
            if call.dialed.is_some() || call.status.is_some() {
                count = count.saturating_add(1);
            }
        }
        count
    }

    /// What happens to one more connection that comes from `ip`.
    fn entry_for(&self, ip: &[u8]) -> Entry {
        let mut callers = Vec::new();
        for (place, call) in self.calls.iter().enumerate() {
            if call.dialed.is_none() && call.error.is_none() {
                callers.push(Caller {
                    place,
                    ip: &call.ip,
                    is_proved: call.name.is_some(),
                });
            }
        }
        entry(ip, &callers, most_near(self.target))
    }

    /// Whether a connection that comes from `ip` would take the place of another. Over QUIC, it
    /// first has to prove then that it does come from there.
    pub(super) fn is_crowded(&self, ip: &[u8]) -> bool {
        self.entry_for(ip) != Entry::Free
    }

    /// Makes room for a connection that comes from `ip`, and gives whether there is any.
    pub(super) fn make_room(&mut self, ip: &[u8]) -> bool {
        // Those that want too much are told so once they have said who they are, but there
        // is an end to that.
        if self.proved() >= self.most_calls() {
            return false;
        }
        match self.entry_for(ip) {
            Entry::Free => true,
            Entry::Instead(place) => {
                if let Some(call) = self.calls.get_mut(place) {
                    call.fail("another connection needs its place");
                }
                true
            }
            Entry::Refused => false,
        }
    }

    /// How many bytes are kept for all nodes, or will be soon.
    fn keeps(&self) -> usize {
        let mut bytes = 0usize;
        for call in &self.calls {
            bytes = bytes.saturating_add(call.keeps());
        }
        bytes
    }

    /// Hands the requests of a node to the chain that are due and for whose answers there is room.
    /// The others wait, so that nothing is prepared that can't be sent.
    pub(super) fn hand_on(&mut self, place: usize, now: u64) {
        let is_due = |call: &Call| call.asked.iter().any(|(at, _, _)| *at <= now);
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        if !is_due(call) {
            return;
        }
        // What was taken since the last look makes room.
        call.link.count();
        let mut all = self.keeps();
        let Some(call) = self.calls.get_mut(place) else {
            return;
        };
        let peer = call.number;
        let mut events = Vec::new();
        for (at, stream, request) in std::mem::take(&mut call.asked) {
            if at > now {
                call.asked.push((at, stream, request));
                continue;
            }
            let protocol = request.protocol();
            if !call.link.is_awaited(stream) {
                // The other node has given up on it.
                call.link.finish(stream);
                call.to_us.close(protocol);
                continue;
            }
            let room = if call.answers(protocol) < MOST_ANSWERS {
                for_answer(call.keeps_of_answers(), all)
            } else {
                None
            };
            let Some(most) = room else {
                call.asked
                    .push((now.saturating_add(AGAIN), stream, request));
                continue;
            };
            call.to_us.close(protocol);
            call.preparing.push(Prepared {
                stream,
                protocol,
                most,
            });
            all = all.saturating_add(most);
            events.push(Event::Asked {
                peer,
                stream,
                request,
                most,
            });
        }
        for event in events {
            self.tell(event);
        }
    }

    /// Looks once a second how far all nodes are with what is kept for them. Those that take
    /// nothing, or for which too much is kept, have to go.
    pub(super) fn look_at_waiting(&mut self, now: u64) {
        let mut kept = Vec::new();
        for place in 0..self.calls.len() {
            let Some(call) = self.calls.get_mut(place) else {
                break;
            };
            let late = call.look(now);
            let bytes = call.keeps();
            if bytes > MOST_FOR_ONE {
                call.fail("it is too slow");
            }
            if call.error.is_none() {
                kept.push((bytes, place));
            }
            for _ in 0..late {
                self.blame(place, Fault::Slow, now);
            }
        }
        // The most first.
        kept.sort_unstable();
        kept.reverse();
        for place in surplus(&kept, MOST_FOR_ALL) {
            if let Some(call) = self.calls.get_mut(place) {
                call.fail("it is too slow, and others need the memory");
            }
        }
    }

    /// Sees to it that RPCs of gossip that have begun don't fill the memory. The node goes whose
    /// RPC began first, as one that comes is soon whole.
    pub(super) fn check_unfinished(&mut self, now: u64) {
        let mut all = 0usize;
        for call in self.calls.iter_mut() {
            if let Some((_, bytes)) = call.link.unfinished(now) {
                all = all.saturating_add(bytes);
            }
        }
        if all <= MOST_UNFINISHED {
            return;
        }
        let mut begun = Vec::new();
        for (place, call) in self.calls.iter_mut().enumerate() {
            if let Some((since, bytes)) = call.link.unfinished(now) {
                begun.push((since, bytes, place));
            }
        }
        begun.sort_unstable();
        let begun: Vec<(usize, usize)> = begun
            .into_iter()
            .map(|(_, bytes, place)| (bytes, place))
            .collect();
        for place in surplus(&begun, MOST_UNFINISHED) {
            if let Some(call) = self.calls.get_mut(place) {
                call.fail("its long RPC has no end, and others need the memory");
            }
        }
    }
}
