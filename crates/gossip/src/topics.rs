// The topics of the beacon chain, such as `/eth2/6a95a1a9/beacon_block/ssz_snappy`. The
// eight digits name the fork, so that each has its own.

/// What a topic is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Topic {
    Block,
    Aggregate,
    Exit,
    ProposerSlashing,
    AttesterSlashing,
    CredentialsChange,
    Contribution,
    /// The columns of one subnet.
    Column(u64),
}

/// All topics but those of columns.
const SINGLE: [Topic; 7] = [
    Topic::Block,
    Topic::Aggregate,
    Topic::Exit,
    Topic::ProposerSlashing,
    Topic::AttesterSlashing,
    Topic::CredentialsChange,
    Topic::Contribution,
];

const COLUMN: &str = "data_column_sidecar_";
const DIGITS: &[u8; 16] = b"0123456789abcdef";

impl Topic {
    fn word(self) -> &'static str {
        match self {
            Topic::Block => "beacon_block",
            Topic::Aggregate => "beacon_aggregate_and_proof",
            Topic::Exit => "voluntary_exit",
            Topic::ProposerSlashing => "proposer_slashing",
            Topic::AttesterSlashing => "attester_slashing",
            Topic::CredentialsChange => "bls_to_execution_change",
            Topic::Contribution => "sync_committee_contribution_and_proof",
            Topic::Column(_) => COLUMN,
        }
    }

    /// The name on the network, under the rules that a digest stands for.
    pub fn name(self, digest: [u8; 4]) -> Vec<u8> {
        let mut out = b"/eth2/".to_vec();
        for byte in digest {
            for digit in [byte >> 4, byte & 15] {
                if let Some(digit) = DIGITS.get(digit as usize) {
                    out.push(*digit);
                }
            }
        }
        out.push(b'/');
        out.extend_from_slice(self.word().as_bytes());
        if let Topic::Column(subnet) = self {
            put_number(&mut out, subnet);
        }
        out.extend_from_slice(b"/ssz_snappy");
        out
    }

    /// The digest and the topic of a name.
    pub fn read(name: &[u8]) -> Option<([u8; 4], Topic)> {
        let rest = name.strip_prefix(b"/eth2/")?;
        let digits = rest.first_chunk::<8>()?;
        let mut digest = [0; 4];
        for (byte, pair) in digest.iter_mut().zip(digits.chunks(2)) {
            for digit in pair {
                *byte = *byte << 4 | digit_value(*digit)?;
            }
        }
        let word = rest
            .get(8..)?
            .strip_prefix(b"/")?
            .strip_suffix(b"/ssz_snappy")?;
        for topic in SINGLE {
            if topic.word().as_bytes() == word {
                return Some((digest, topic));
            }
        }
        let subnet = read_number(word.strip_prefix(COLUMN.as_bytes())?)?;
        Some((digest, Topic::Column(subnet)))
    }
}

fn digit_value(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

fn put_number(out: &mut Vec<u8>, number: u64) {
    let mut digits = Vec::new();
    let mut left = number;
    // No number has more digits.
    for _ in 0..20 {
        digits.push(b'0' + (left % 10) as u8);
        left /= 10;
        if left == 0 {
            break;
        }
    }
    digits.reverse();
    out.extend_from_slice(&digits);
}

/// Reads a number of up to four digits, in the one way to write it.
fn read_number(digits: &[u8]) -> Option<u64> {
    let is_padded = digits.len() > 1 && digits.first() == Some(&b'0');
    if digits.is_empty() || digits.len() > 4 || is_padded {
        return None;
    }
    let mut number = 0u64;
    for digit in digits {
        match digit {
            b'0'..=b'9' => {
                number = number
                    .saturating_mul(10)
                    .saturating_add((*digit - b'0') as u64)
            }
            _ => return None,
        }
    }
    Some(number)
}
