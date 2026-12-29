// How values of the consensus types look in JSON, as in the types of beacon-APIs.

use crate::text::{put, put_bool, put_byte, put_hex, put_number, put_text};
use types::{Bits, Capacity, Memo, Seq, Spec, Ssz, Tracked};

/// A value that can be written as JSON. Which members it has may depend on the
/// fork, as in SSZ.
pub trait ToJson: Sized {
    /// Whether these are bytes, a list of which is one hexadecimal text.
    const IS_BYTE: bool = false;

    /// Adds the value. It walks through it and writes as it goes.
    fn put_json(&self, s: &Spec, out: &mut Vec<u8>);

    /// How many items it has, if it can be so long that some of them are written at a time.
    fn items(&self) -> Option<usize> {
        None
    }

    /// Adds `count` of these items from `start` on, with what comes before the first item and
    /// after the last. A value that isn't such a list is added as a whole.
    fn put_items(&self, s: &Spec, _start: usize, _count: usize, out: &mut Vec<u8>) {
        self.put_json(s, out);
    }

    /// The value as a byte, if it is one.
    fn byte(&self) -> u8 {
        0
    }
}

/// The JSON of a value.
pub fn to_json<T: ToJson>(s: &Spec, value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    value.put_json(s, &mut out);
    out
}

/// Adds a list with an entry for each item. `is_first` says whether the list has none yet.
fn put_each<T: ToJson>(items: &[T], is_first: &mut bool, s: &Spec, out: &mut Vec<u8>) {
    for item in items {
        out.push(if *is_first { b'[' } else { b',' });
        *is_first = false;
        item.put_json(s, out);
    }
}

/// Writes a list with these items.
pub(crate) fn put_list<T: ToJson>(items: &[T], s: &Spec, out: &mut Vec<u8>) {
    let mut is_first = true;
    put_each(items, &mut is_first, s, out);
    end_items(is_first, out);
}

/// Ends a list that `put_each` began.
fn end_items(is_first: bool, out: &mut Vec<u8>) {
    if is_first {
        out.push(b'[');
    }
    out.push(b']');
}

impl ToJson for u8 {
    const IS_BYTE: bool = true;

    fn put_json(&self, _s: &Spec, out: &mut Vec<u8>) {
        put_number(out, *self as u64);
    }

    fn byte(&self) -> u8 {
        *self
    }
}

impl ToJson for u16 {
    fn put_json(&self, _s: &Spec, out: &mut Vec<u8>) {
        put_number(out, *self as u64);
    }
}

impl ToJson for u64 {
    fn put_json(&self, _s: &Spec, out: &mut Vec<u8>) {
        put_number(out, *self);
    }
}

impl ToJson for bool {
    fn put_json(&self, _s: &Spec, out: &mut Vec<u8>) {
        put_bool(out, *self);
    }
}

impl<const N: usize> ToJson for [u8; N] {
    fn put_json(&self, _s: &Spec, out: &mut Vec<u8>) {
        put_hex(out, self);
    }
}

impl<T: ToJson, C> ToJson for Seq<T, C> {
    fn put_json(&self, s: &Spec, out: &mut Vec<u8>) {
        if !T::IS_BYTE {
            put_list(self, s, out);
            return;
        }
        put(out, "\"0x");
        for item in self.iter() {
            put_byte(out, item.byte());
        }
        out.push(b'"');
    }
}

/// The long lists of the state. Those of bytes hold the validators' flags, which
/// are numbers.
impl<T: ToJson, C> ToJson for Tracked<T, C> {
    fn put_json(&self, s: &Spec, out: &mut Vec<u8>) {
        let mut is_first = true;
        for page in self.pages() {
            put_each(page, &mut is_first, s, out);
        }
        end_items(is_first, out);
    }

    fn items(&self) -> Option<usize> {
        Some(self.len())
    }

    fn put_items(&self, s: &Spec, start: usize, count: usize, out: &mut Vec<u8>) {
        let end = start.saturating_add(count);
        if start == 0 {
            out.push(b'[');
        }
        for place in start..end.min(self.len()) {
            if let Some(item) = self.get(place) {
                if place > 0 {
                    out.push(b',');
                }
                item.put_json(s, out);
            }
        }
        if end >= self.len() {
            out.push(b']');
        }
    }
}

impl<T: ToJson> ToJson for Memo<T> {
    fn put_json(&self, s: &Spec, out: &mut Vec<u8>) {
        let value: &T = self;
        value.put_json(s, out);
    }
}

/// Bits look like their SSZ, with the bit that ends a list.
impl<C: Capacity> ToJson for Bits<C> {
    fn put_json(&self, s: &Spec, out: &mut Vec<u8>) {
        let mut bytes = Vec::new();
        self.write(s, &mut bytes);
        put_hex(out, &bytes);
    }
}

/// Adds one member's value.
macro_rules! put_member {
    ($value:expr, $s:expr, $out:expr) => {
        $value.put_json($s, $out)
    };
    ($value:expr, $s:expr, $out:expr, wide_number) => {
        $crate::text::put_wide_number($out, &$value)
    };
    ($value:expr, $s:expr, $out:expr, text) => {
        $crate::text::put_text_bytes($out, &$value)
    };
}

/// Reads one member's value.
macro_rules! read_member {
    ($s:expr, $object:expr, $name:expr, $place:expr) => {
        $crate::reading::member($s, $object, $name, $place)
    };
    ($s:expr, $object:expr, $name:expr, $place:expr, wide_number) => {
        $crate::reading::wide_member($object, $name, $place)
    };
    ($s:expr, $object:expr, $name:expr, $place:expr, text) => {
        $crate::reading::text_member($s, $object, $name, $place)
    };
}

/// The name that a field has in JSON, which is its own unless another one is given.
macro_rules! shown {
    ($field:ident) => {
        stringify!($field)
    };
    ($field:ident, $name:ident) => {
        stringify!($name)
    };
}

/// How many members an object has.
#[cfg(test)]
pub(crate) fn count_members(text: &[u8]) -> usize {
    match json::parse(text) {
        Ok(json) => json.members().len(),
        Err(_) => 0,
    }
}

/// How many of a container's fields are there.
#[cfg(test)]
pub(crate) fn count_fields(active: &[u8]) -> usize {
    let mut count = 0usize;
    for byte in active {
        count = count.saturating_add(byte.count_ones() as usize);
    }
    count
}

/// How many items of a long list one step adds.
const STEP: usize = 512;

/// One step on the way through a long container: a member, or some items of one.
#[derive(Clone, Copy)]
pub(crate) struct Step {
    pub member: usize,
    pub start: usize,
    pub count: usize,
}

/// A container that can be written as JSON step by step.
pub(crate) trait InSteps {
    /// All steps, in order.
    fn steps(&self, s: &Spec) -> Vec<Step>;

    /// Adds what one step says. The end of the object has to come after the last one.
    fn put_step(&self, s: &Spec, step: &Step, out: &mut Vec<u8>);
}

/// Adds the steps for a member, which has so many items if it is a long list.
pub(crate) fn add_steps(steps: &mut Vec<Step>, member: usize, items: Option<usize>) {
    // An empty list takes a step, too.
    let count = items.unwrap_or(0).div_ceil(STEP).max(1);
    for i in 0..count {
        steps.push(Step {
            member,
            start: i.saturating_mul(STEP),
            count: STEP,
        });
    }
}

/// Starts a member with its name if this is its first step.
pub(crate) fn begin_step(step: &Step, name: &str, out: &mut Vec<u8>) {
    if step.start == 0 {
        out.push(if step.member == 0 { b'{' } else { b',' });
        put_text(out, name);
        out.push(b':');
    }
}

/// Lets a container that is declared `in steps` be written step by step. Each field has its name
/// in JSON, and the forks that have it after a comma.
macro_rules! in_steps {
    ([] $($rest:tt)*) => {};
    ([steps] $name:ident { $($field:ident $shown:expr, [$($when:tt)*];)* }) => {
        impl InSteps for $name {
            fn steps(&self, s: &Spec) -> Vec<Step> {
                let mut steps = Vec::new();
                let mut member = 0usize;
                $(
                    if types::presence!(s $($when)*) == types::Presence::Here {
                        add_steps(&mut steps, member, self.$field.items());
                    }
                    member = member.saturating_add(1);
                )*
                let _ = member;
                steps
            }

            fn put_step(&self, s: &Spec, step: &Step, out: &mut Vec<u8>) {
                let mut member = 0usize;
                $(
                    if step.member == member {
                        begin_step(step, $shown, out);
                        self.$field.put_items(s, step.start, step.count, out);
                        return;
                    }
                    member = member.saturating_add(1);
                )*
                let _ = member;
            }
        }
    };
}

/// Says how containers look in JSON: their members, in order, with the forks
/// that have them. All fields have to be named, or it doesn't compile, and a
/// test compares the forks with those in `types`. A field that replaced another one in some
/// fork is `named` as that one. A very long container is declared `in steps`.
macro_rules! members {
    ($($name:ident $(in $steps:ident)? {
        $($field:ident $(named $shown:ident)? $(as $how:ident)? $([$($when:tt)*])?;)*
    })*) => {
        $(
            impl ToJson for $name {
                fn put_json(&self, s: &Spec, out: &mut Vec<u8>) {
                    let mut object = Object::open(out);
                    let $name { $($field,)* } = self;
                    $(
                        if types::presence!(s $(, $($when)*)?) == types::Presence::Here {
                            object.name(out, shown!($field $(, $shown)?));
                            put_member!(*$field, s, out $(, $how)?);
                        }
                    )*
                    object.close(out);
                }
            }

            in_steps!([$($steps)?] $name {
                $($field shown!($field $(, $shown)?), [$(, $($when)*)?];)*
            });

            impl FromJson for $name {
                fn from_json(s: &Spec, value: &Json) -> Result<$name, Misread> {
                    let mut found = <$name as types::Ssz>::zero(s);
                    $(
                        if types::presence!(s $(, $($when)*)?) == types::Presence::Here {
                            let place = &mut found.$field;
                            let name = shown!($field $(, $shown)?);
                            read_member!(s, value, name, place $(, $how)?)?;
                        }
                    )*
                    Ok(found)
                }
            }
        )*

        /// How many members the zero value of each container has in JSON, and how
        /// many fields `types` says it has.
        #[cfg(test)]
        pub(crate) fn member_counts(s: &Spec) -> Vec<(&'static str, usize, usize)> {
            let mut found = Vec::new();
            $(
                let zero = <$name as types::Ssz>::zero(s);
                let members = $crate::values::count_members(&$crate::to_json(s, &zero));
                let fields = $crate::values::count_fields(&zero.leaves(s).active());
                found.push((stringify!($name), members, fields));
            )*
            found
        }
    };
}
