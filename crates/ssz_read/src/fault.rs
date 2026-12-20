// Why an encoding was refused.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Fault {
    /// It is empty, where the type needs at least one byte.
    EmptyEncoding,
    /// Its first offset doesn't point at the end of the fixed part.
    FirstOffset,
    /// It holds more elements than the limit.
    Limit,
    /// A boolean is neither 0 nor 1.
    NotABit,
    /// A bit list has no delimiter.
    NoDelimiter,
    /// A union has no room for its selector.
    NoSelector,
    /// The first offset points inside the table of offsets.
    OffsetBelowTable,
    /// An offset lies past the end.
    OffsetPastScope,
    /// The first offset is no multiple of four.
    OffsetUnaligned,
    /// An offset is above the next one.
    OffsetUnordered,
    /// A bit vector sets a bit past its length.
    PaddingBits,
    /// The length isn't that of the type.
    Scope,
    /// The input is shorter than the fixed part.
    ScopeTooSmall,
    /// The input isn't a whole number of elements.
    ScopeUndivided,
    /// A bit list goes on after its delimiter.
    TrailingZeros,
    /// The union has no such option.
    UnknownSelector,
}

impl Fault {
    /// The name that the official vectors use.
    pub fn name(&self) -> &'static str {
        match self {
            Fault::EmptyEncoding => "EMPTY_ENCODING",
            Fault::FirstOffset => "FIRST_OFFSET",
            Fault::Limit => "LIMIT",
            Fault::NotABit => "NOT_A_BIT",
            Fault::NoDelimiter => "NO_DELIMITER",
            Fault::NoSelector => "NO_SELECTOR",
            Fault::OffsetBelowTable => "OFFSET_BELOW_TABLE",
            Fault::OffsetPastScope => "OFFSET_PAST_SCOPE",
            Fault::OffsetUnaligned => "OFFSET_UNALIGNED",
            Fault::OffsetUnordered => "OFFSET_UNORDERED",
            Fault::PaddingBits => "PADDING_BITS",
            Fault::Scope => "SCOPE",
            Fault::ScopeTooSmall => "SCOPE_TOO_SMALL",
            Fault::ScopeUndivided => "SCOPE_UNDIVIDED",
            Fault::TrailingZeros => "TRAILING_ZEROS",
            Fault::UnknownSelector => "UNKNOWN_SELECTOR",
        }
    }
}
