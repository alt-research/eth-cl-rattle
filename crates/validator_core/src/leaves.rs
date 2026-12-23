// The leaves that each post-quantum key has used, which are on the disk before a signature
// leaves: `XMSSLeafCounter` of the consensus specs, from Izar on.
//
// A leaf is a one-time key, and one that signs two messages gives itself away. So each
// message is signed at a new leaf, whatever it is, and that leaf is in this file first. The
// file is like the journal: a start with each key, how many leaves it has and below which
// one they may have been used, and then a frame each time that some keys need more. Leaves
// are handed out only below what is on the disk.
//
// A frame may reserve leaves ahead, so that most signatures need no write. A crash loses
// those, but never gives one twice, since the next start goes on from what the disk says.
// The file never goes back: one that does is refused. This makes the bytes and reads them;
// the program writes them, as `Write` says.

use crate::frames::{self, Bytes, has_mark, mark};
use crate::journal::Broken;
use json::Json;
use slashing_protection::Root;
use table::Table;
use types::PqPubkey;

const MAGIC: &[u8] = b"xmss leaves 1\n";
/// What the marks of its frames are made from.
pub(crate) const TAG: &[u8] = b"leaves";
/// The leaves of a whole key, `XMSS_KEY_LEAVES`.
pub const LEAVES: u64 = 1 << 32;
/// A file with more bytes than this is written anew, with one entry for each key.
const LONG: u64 = 1 << 20;
/// The version of the file that hands the counts over to another program.
const VERSION: &str = "xmss-leaves-1";

/// Why a key gets no leaf, or can't be added.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// The key isn't counted here, so nobody knows which of its leaves are used.
    Unknown,
    /// All of its leaves are used. It needs a new key.
    Spent,
    /// It is counted already: it isn't new, or has another number of leaves.
    Known,
    /// The number of leaves is wrong.
    Leaves,
    /// A later write took the place of the one that was to hold this leaf.
    Stale,
}

/// Why a program may not start with its keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Opening {
    /// The file is lost, and the program has keys, which may have signed.
    Lost,
    /// The file is of another network.
    Network,
    Broken(Broken),
    /// A key that the file doesn't count.
    Uncounted(PqPubkey),
}

/// Where a key comes from that the counter doesn't know of.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Origin {
    /// It was just made here, and never signed.
    New,
    /// From another counter, which says that the leaves below this one may have been used.
    From(u64),
}

/// Why a file of another program can't be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadFile {
    Json,
    Format,
    Version,
    Network,
    /// It has a key that is counted here with another number of leaves.
    Leaves,
}

#[derive(Clone, Copy)]
struct Count {
    leaves: u64,
    /// The next leaf to hand out. Those below it are used, or lost.
    next: u64,
    /// The disk has it that the leaves below this one may have been used.
    kept: u64,
    /// The most that any write said, whether it is on the disk or not.
    said: u64,
}

/// A leaf that is on the disk as used, for one message. It can't be copied.
pub struct Leaf {
    key: PqPubkey,
    index: u64,
}

impl Leaf {
    pub fn key(&self) -> &PqPubkey {
        &self.key
    }

    pub fn index(&self) -> u64 {
        self.index
    }
}

/// What has to be on the disk before some leaves are handed out by `Leaves::written`.
pub struct Write {
    /// What to put on the disk and sync. If it is empty, there is nothing to write.
    pub bytes: Vec<u8>,
    /// Whether the bytes take the place of the file, as a new one that is renamed to its
    /// name. Else they come after its end.
    pub anew: bool,
    number: u64,
    /// The place of each key that the bytes count, and below which leaf.
    raises: Vec<(usize, u64)>,
    leaves: Vec<Result<(usize, u64), Refused>>,
}

pub struct Leaves {
    network: Root,
    counts: Table<PqPubkey, Count>,
    /// How many leaves a write reserves after those that are handed out.
    ahead: u64,
    /// The number of the next frame.
    frame: u64,
    length: u64,
    /// The number of the last write with bytes.
    writes: u64,
    /// Whether that one may not be on the disk, so that the next one has to be the whole file.
    unsure: bool,
}

impl Leaves {
    /// A counter without keys, whose writes reserve `ahead` leaves more than they need.
    pub fn new(network: Root, ahead: u64) -> Leaves {
        Leaves {
            network,
            counts: Table::new(),
            ahead,
            frame: 1,
            length: 0,
            writes: 0,
            // The first write makes the file.
            unsure: true,
        }
    }

    /// The counter of a program that has these keys, from its file. Without one, it may
    /// start only without keys, since any key may have signed. The second result says
    /// whether the end of the file was cut off, as after a crash.
    pub fn open(
        file: Option<&[u8]>,
        network: &Root,
        keys: &[PqPubkey],
        ahead: u64,
    ) -> Result<(Leaves, bool), Opening> {
        let Some(bytes) = file else {
            if keys.is_empty() {
                return Ok((Leaves::new(*network, ahead), false));
            }
            return Err(Opening::Lost);
        };
        let (leaves, was_cut) = Leaves::read(bytes, ahead).map_err(Opening::Broken)?;
        if leaves.network != *network {
            return Err(Opening::Network);
        }
        for key in keys {
            if !leaves.counts.contains(key) {
                return Err(Opening::Uncounted(*key));
            }
        }
        Ok((leaves, was_cut))
    }

    /// Reads a file, whose network is in it. The leaves that it reserves are lost.
    pub fn read(bytes: &[u8], ahead: u64) -> Result<(Leaves, bool), Broken> {
        let rest = bytes.strip_prefix(MAGIC).ok_or(Broken::Start)?;
        let mut left = Bytes { rest };
        let network: Root = left.take().ok_or(Broken::Start)?;
        let start = left.frame(TAG, &network, 0).ok_or(Broken::Start)?;
        let mut leaves = Leaves::new(network, ahead);
        leaves.note(start)?;
        let mut was_cut = false;
        // Each turn reads at least one byte.
        for i in 0..bytes.len() {
            if left.rest.is_empty() {
                break;
            }
            let number = (i as u64).saturating_add(1);
            let before = left.rest;
            let Some(content) = left.frame(TAG, &network, number) else {
                if has_mark(before, &mark(TAG, &network, number.saturating_add(1))) {
                    return Err(Broken::Frame(number));
                }
                was_cut = true;
                break;
            };
            leaves.note(content)?;
        }
        Ok((leaves, was_cut))
    }

    /// Notes what a frame says.
    fn note(&mut self, content: &[u8]) -> Result<(), Broken> {
        let mut entries = Bytes { rest: content };
        for _ in 0..content.len() {
            if entries.rest.is_empty() {
                break;
            }
            let key: PqPubkey = entries.take().ok_or(Broken::Contradiction)?;
            let leaves = entries.number().ok_or(Broken::Contradiction)?;
            let used = entries.number().ok_or(Broken::Contradiction)?;
            if leaves == 0 || leaves > LEAVES || used > leaves {
                return Err(Broken::Contradiction);
            }
            if let Some(count) = self.counts.get(&key)
                && (count.leaves != leaves || used < count.kept)
            {
                return Err(Broken::Contradiction);
            }
            let count = Count {
                leaves,
                next: used,
                kept: used,
                said: used,
            };
            self.counts.insert(key, count);
        }
        Ok(())
    }

    pub fn network(&self) -> &Root {
        &self.network
    }

    /// All keys that are counted.
    pub fn keys(&self) -> Vec<PqPubkey> {
        let mut keys = Vec::with_capacity(self.counts.len());
        for (key, _) in self.counts.entries() {
            keys.push(*key);
        }
        keys
    }

    /// The leaf where a key signs next, if it is counted.
    pub fn next(&self, key: &PqPubkey) -> Option<u64> {
        Some(self.counts.get(key)?.next)
    }

    /// How many leaves a key has left, if it is counted.
    pub fn left(&self, key: &PqPubkey) -> Option<u64> {
        let count = self.counts.get(key)?;
        Some(count.leaves.saturating_sub(count.next))
    }

    /// Counts a key from now on, which has `leaves` leaves: 2^32, unless it is a key of a
    /// test. A key that was made here is new; others come with the count of where they were.
    /// It gets no leaves until the write is on the disk.
    pub fn add(&mut self, key: &PqPubkey, leaves: u64, origin: Origin) -> Result<Write, Refused> {
        if leaves == 0 || leaves > LEAVES {
            return Err(Refused::Leaves);
        }
        let used = match origin {
            Origin::New => 0,
            Origin::From(used) => used.min(leaves),
        };
        if let Some(count) = self.counts.get(key)
            && (origin == Origin::New || count.leaves != leaves)
        {
            return Err(Refused::Known);
        }
        let place = self.raise(key, leaves, used);
        Ok(self.write(&[place], Vec::new()))
    }

    /// Notes that the leaves of a key below `used` may have been used, and gives its place.
    fn raise(&mut self, key: &PqPubkey, leaves: u64, used: u64) -> usize {
        let count = match self.counts.get(key) {
            Some(old) => Count {
                next: old.next.max(used),
                said: old.said.max(used),
                ..*old
            },
            None => Count {
                leaves,
                next: used,
                kept: 0,
                said: used,
            },
        };
        self.counts.insert(*key, count);
        self.counts.place_of(key).unwrap_or(0)
    }

    /// A leaf for each of some keys, in their order, with one write for all. A key may be
    /// there more than once, and then it gets more than one leaf.
    pub fn take(&mut self, keys: &[PqPubkey]) -> Write {
        let mut leaves = Vec::with_capacity(keys.len());
        let mut raised = Vec::new();
        for key in keys {
            let (Some(place), Some(old)) = (self.counts.place_of(key), self.counts.get(key)) else {
                leaves.push(Err(Refused::Unknown));
                continue;
            };
            let mut count = *old;
            if count.next >= count.leaves {
                leaves.push(Err(Refused::Spent));
                continue;
            }
            let index = count.next;
            count.next = index.saturating_add(1);
            if count.next > count.kept {
                let wanted = count.next.saturating_add(self.ahead).min(count.leaves);
                count.said = count.said.max(wanted);
                // A key that comes again at once is in the frame once. Elsewhere it may be
                // there twice, with the same count, which does no harm.
                if raised.last() != Some(&place) {
                    raised.push(place);
                }
            }
            self.counts.insert(*key, count);
            leaves.push(Ok((place, index)));
        }
        self.write(&raised, leaves)
    }

    /// The whole file anew, as a program writes it when it starts.
    pub fn anew(&mut self) -> Write {
        self.unsure = true;
        self.write(&[], Vec::new())
    }

    /// The write that puts what the counts say of some keys on the disk.
    fn write(&mut self, raised: &[usize], leaves: Vec<Result<(usize, u64), Refused>>) -> Write {
        let anew = self.unsure || self.length > LONG;
        if raised.is_empty() && !anew {
            return Write {
                bytes: Vec::new(),
                anew: false,
                number: 0,
                raises: Vec::new(),
                leaves,
            };
        }
        self.writes = self.writes.saturating_add(1);
        self.unsure = true;
        let mut places = Vec::new();
        if anew {
            for place in 0..self.counts.len() {
                places.push(place);
            }
        } else {
            places.extend_from_slice(raised);
        }
        let mut raises = Vec::with_capacity(places.len());
        let mut content = Vec::new();
        for place in places {
            if let Some((key, count)) = self.counts.entries().get(place) {
                content.extend_from_slice(key);
                content.extend_from_slice(&count.leaves.to_le_bytes());
                content.extend_from_slice(&count.said.to_le_bytes());
                raises.push((place, count.said));
            }
        }
        let bytes = if anew {
            let mut out = MAGIC.to_vec();
            out.extend_from_slice(&self.network);
            out.extend_from_slice(&frames::frame(TAG, &self.network, 0, &content));
            out
        } else {
            frames::frame(TAG, &self.network, self.frame, &content)
        };
        Write {
            bytes,
            anew,
            number: self.writes,
            raises,
            leaves,
        }
    }

    /// Hands out the leaves of a write, which the program has put on the disk and synced,
    /// all of it. If it couldn't, it may drop the write instead: those leaves are lost, and
    /// the next write is the whole file.
    pub fn written(&mut self, write: Write) -> Vec<Result<Leaf, Refused>> {
        let current = write.bytes.is_empty() || write.number == self.writes;
        if !write.bytes.is_empty() && write.number == self.writes {
            for (place, said) in &write.raises {
                if let Some((key, old)) = self.counts.entries().get(*place) {
                    let count = Count {
                        kept: old.kept.max(*said),
                        ..*old
                    };
                    let key = *key;
                    self.counts.insert(key, count);
                }
            }
            self.unsure = false;
            let length = write.bytes.len() as u64;
            if write.anew {
                self.frame = 1;
                self.length = length;
            } else {
                self.frame = self.frame.saturating_add(1);
                self.length = self.length.saturating_add(length);
            }
        }
        let mut out = Vec::with_capacity(write.leaves.len());
        for leaf in write.leaves {
            out.push(match leaf {
                Ok((place, index)) => match self.counts.entries().get(place) {
                    Some((key, count)) if current && index < count.kept => {
                        Ok(Leaf { key: *key, index })
                    }
                    _ => Err(Refused::Stale),
                },
                Err(refused) => Err(refused),
            });
        }
        out
    }

    /// What some keys have used, for another program, in which it may be read with
    /// `import`. Export a key only once it doesn't sign here any more.
    pub fn export(&self, keys: &[PqPubkey]) -> String {
        let mut data = Vec::new();
        for key in keys {
            if let Some(count) = self.counts.get(key) {
                let used = count.next.max(count.said);
                data.push(Json::Object(vec![
                    (String::from("pubkey"), Json::Text(json::to_hex(key))),
                    (String::from("leaves"), Json::Text(count.leaves.to_string())),
                    (
                        String::from("next_leaf_index"),
                        Json::Text(used.to_string()),
                    ),
                ]));
            }
        }
        let about = Json::Object(vec![
            (
                String::from("interchange_format_version"),
                Json::Text(String::from(VERSION)),
            ),
            (
                String::from("genesis_validators_root"),
                Json::Text(json::to_hex(&self.network)),
            ),
        ]);
        json::write(&Json::Object(vec![
            (String::from("metadata"), about),
            (String::from("data"), Json::List(data)),
        ]))
    }

    /// Adds what another program's file says has been used, and never less than was used
    /// here. The keys get no more leaves until the write is on the disk.
    pub fn import(&mut self, text: &[u8]) -> Result<Write, BadFile> {
        let file = json::parse(text).map_err(|_| BadFile::Json)?;
        let about = file.get("metadata").ok_or(BadFile::Format)?;
        let version = about
            .get("interchange_format_version")
            .ok_or(BadFile::Format)?;
        if version.text() != Some(VERSION) {
            return Err(BadFile::Version);
        }
        let network: Root = fixed(about.get("genesis_validators_root"))?;
        if network != self.network {
            return Err(BadFile::Network);
        }
        // Nothing counts before all of it could be read.
        let mut found = Vec::new();
        for entry in list(file.get("data"))? {
            let key: PqPubkey = fixed(entry.get("pubkey"))?;
            let leaves = number(entry.get("leaves"))?;
            let used = number(entry.get("next_leaf_index"))?;
            if leaves == 0 || leaves > LEAVES || used > leaves {
                return Err(BadFile::Format);
            }
            if let Some(count) = self.counts.get(&key)
                && count.leaves != leaves
            {
                return Err(BadFile::Leaves);
            }
            found.push((key, leaves, used));
        }
        let mut raised = Vec::new();
        for (key, leaves, used) in found {
            raised.push(self.raise(&key, leaves, used));
        }
        Ok(self.write(&raised, Vec::new()))
    }
}

fn fixed<const N: usize>(value: Option<&Json>) -> Result<[u8; N], BadFile> {
    let bytes = value
        .ok_or(BadFile::Format)?
        .bytes()
        .ok_or(BadFile::Format)?;
    <[u8; N]>::try_from(bytes.as_slice()).map_err(|_| BadFile::Format)
}

fn number(value: Option<&Json>) -> Result<u64, BadFile> {
    let digits = value
        .ok_or(BadFile::Format)?
        .text()
        .ok_or(BadFile::Format)?;
    if digits.starts_with('+') {
        return Err(BadFile::Format);
    }
    u64::from_str_radix(digits, 10).map_err(|_| BadFile::Format)
}

fn list(value: Option<&Json>) -> Result<&[Json], BadFile> {
    match value {
        Some(Json::List(items)) => Ok(items),
        _ => Err(BadFile::Format),
    }
}
