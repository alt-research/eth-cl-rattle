// Choosing the form of an answer by the `Accept` header, as in RFC 9110.

use crate::response::Kind;

/// The weight in a media range, in thousandths. One that can't be read counts as
/// the highest, so that it rules nothing out.
fn weight(parameters: &str) -> u32 {
    for parameter in parameters.split(';') {
        let Some((name, value)) = parameter.split_once('=') else {
            continue;
        };
        if !name.trim().eq_ignore_ascii_case("q") {
            continue;
        }
        let (whole, part) = match value.trim().split_once('.') {
            Some((whole, part)) => (whole, part),
            None => (value.trim(), ""),
        };
        if whole != "0" {
            return 1000;
        }
        let mut thousandths = 0u32;
        let mut unit = 100u32;
        for digit in part.bytes().take(3) {
            if !digit.is_ascii_digit() {
                return 1000;
            }
            let digit = (digit & 15) as u32;
            thousandths = thousandths.saturating_add(digit.saturating_mul(unit));
            unit /= 10;
        }
        return thousandths;
    }
    1000
}

/// How well a range fits a type: 3 if it names it, 2 for `type/*`, 1 for `*/*`,
/// and 0 if it doesn't.
fn fit(range: &str, name: &str) -> u8 {
    if range.eq_ignore_ascii_case(name) {
        return 3;
    }
    // Java sends a bare `*`.
    if range == "*/*" || range == "*" {
        return 1;
    }
    if let (Some((kind, "*")), Some((own, _))) = (range.split_once('/'), name.split_once('/')) {
        if kind.eq_ignore_ascii_case(own) {
            return 2;
        }
    }
    0
}

/// How much a client wants a type. The range that fits best decides.
fn wish(accept: &str, name: &str) -> u32 {
    let mut best_fit = 0;
    let mut wish = 0;
    for entry in accept.split(',') {
        let (range, parameters) = match entry.split_once(';') {
            Some((range, parameters)) => (range, parameters),
            None => (entry, ""),
        };
        let fit = fit(range.trim(), name);
        if fit > best_fit {
            best_fit = fit;
            wish = weight(parameters);
        }
    }
    wish
}

/// The form that a client wants most among those on offer. If it wants several
/// equally, the first one on offer wins. Without a header, that is also so.
pub(crate) fn choose(accept: Option<&str>, on_offer: &[Kind]) -> Option<Kind> {
    let Some(accept) = accept else {
        return on_offer.first().copied();
    };
    let mut best = None;
    let mut most = 0;
    for kind in on_offer {
        let wish = wish(accept, kind.name());
        if wish > most {
            most = wish;
            best = Some(*kind);
        }
    }
    best
}
