// The default gateway, from Linux's table of IPv4 routes in `/proc/net/route`, whose lines
// have the interface, the destination, the gateway, the flags, three counters, the mask
// and more, between tabs. Addresses are in hexadecimal, in the order of the machine.

/// The longest table that is read.
pub const MOST_TABLE: usize = 64 << 10;

/// The flags of a route that is up and goes through a gateway.
const UP: u32 = 1;
const GATEWAY: u32 = 2;

/// The gateway of the default route with the lowest metric, if there is one.
pub fn default_gateway(table: &str) -> Option<[u8; 4]> {
    if table.len() > MOST_TABLE {
        return None;
    }
    let mut best: Option<([u8; 4], u32)> = None;
    // The first line names the columns.
    for line in table.split('\n').skip(1) {
        let mut fields: Vec<u32> = Vec::new();
        for (at, field) in line.split('\t').enumerate() {
            if at == 0 {
                continue;
            }
            if at > 7 {
                break;
            }
            let radix = if at == 6 { 10 } else { 16 };
            match u32::from_str_radix(field.trim(), radix) {
                Ok(number) => fields.push(number),
                Err(_) => break,
            }
        }
        let [destination, gateway, flags, _, _, metric, mask] = fields.as_slice() else {
            continue;
        };
        let is_default = *destination == 0 && *mask == 0 && *gateway != 0;
        if !is_default || flags & UP == 0 || flags & GATEWAY == 0 {
            continue;
        }
        let is_better = match best {
            Some((_, known)) => *metric < known,
            None => true,
        };
        if is_better {
            best = Some((gateway.to_le_bytes(), *metric));
        }
    }
    best.map(|(gateway, _)| gateway)
}
