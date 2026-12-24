//! Structures of plain values and their one encoding, for records, snapshots and the server's interface.

use alloc::string::String;
use alloc::vec::Vec;

use crate::cbor::{Malformed, Reader, Writer};
use crate::keys::Scope;

/// How a value is written; the counterpart accepts nothing else.
pub(crate) trait Codec: Sized {
    fn write(&self, w: &mut Writer);
    fn read(r: &mut Reader) -> Result<Self, Malformed>;
}

impl Codec for u64 {
    fn write(&self, w: &mut Writer) {
        w.uint(*self);
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        r.uint()
    }
}

impl Codec for u32 {
    fn write(&self, w: &mut Writer) {
        w.uint((*self).into());
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        r.uint()?.try_into().map_err(|_| Malformed)
    }
}

/// Nothing: an empty array.
impl Codec for () {
    fn write(&self, w: &mut Writer) {
        w.array(0);
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        r.tuple(0)
    }
}

impl Codec for Scope {
    fn write(&self, w: &mut Writer) {
        w.uint(self.code());
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        Scope::from_code(r.uint()?).ok_or(Malformed)
    }
}

impl Codec for bool {
    fn write(&self, w: &mut Writer) {
        w.uint((*self).into());
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        match r.uint()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Malformed),
        }
    }
}

impl Codec for String {
    fn write(&self, w: &mut Writer) {
        w.text(self);
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        Ok(r.text()?.into())
    }
}

impl<const N: usize> Codec for [u8; N] {
    fn write(&self, w: &mut Writer) {
        w.bytes(self);
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        r.fixed()
    }
}

impl Codec for Vec<u8> {
    fn write(&self, w: &mut Writer) {
        w.bytes(self);
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        Ok(r.bytes()?.into())
    }
}

impl<T: Codec> Codec for Option<T> {
    fn write(&self, w: &mut Writer) {
        match self {
            Some(value) => value.write(w),
            None => {
                w.null();
            }
        }
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        if r.null() { Ok(None) } else { T::read(r).map(Some) }
    }
}

impl<T: Codec> Codec for Vec<T> {
    fn write(&self, w: &mut Writer) {
        w.array(self.len());
        self.iter().for_each(|item| item.write(w));
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        (0..r.array()?).map(|_| T::read(r)).collect()
    }
}

/// A struct written as an array of its fields in order.
macro_rules! structure {
    ($(#[$meta:meta])* $name:ident { $($(#[$field_meta:meta])* $field:ident: $type:ty,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name { $($(#[$field_meta])* pub $field: $type,)+ }

        impl Codec for $name {
            fn write(&self, w: &mut Writer) {
                w.array([$(stringify!($field)),+].len());
                $(self.$field.write(w);)+
            }
            fn read(r: &mut Reader) -> Result<Self, Malformed> {
                r.tuple([$(stringify!($field)),+].len())?;
                Ok(Self { $($field: Codec::read(r)?,)+ })
            }
        }
    };
}

/// An enum without data, written as its number.
macro_rules! code {
    ($(#[$meta:meta])* $name:ident { $($(#[$item_meta:meta])* $item:ident = $code:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name { $($(#[$item_meta])* $item = $code,)+ }

        impl $name {
            pub const ALL: &[Self] = &[$(Self::$item,)+];
        }

        impl Codec for $name {
            fn write(&self, w: &mut Writer) {
                w.uint(*self as u64);
            }
            fn read(r: &mut Reader) -> Result<Self, Malformed> {
                match r.uint()? {
                    $($code => Ok(Self::$item),)+
                    _ => Err(Malformed),
                }
            }
        }
    };
}

/// An enum whose variants carry one value: `[number, value]`.
macro_rules! variants {
    ($(#[$meta:meta])* $name:ident { $($(#[$item_meta:meta])* $item:ident($type:ty) = $code:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
        // Most records are copies, the largest of them; they are handled one at a time.
        #[allow(clippy::large_enum_variant)]
        pub enum $name { $($(#[$item_meta])* $item($type),)+ }

        impl Codec for $name {
            fn write(&self, w: &mut Writer) {
                w.array(2);
                match self {
                    $(Self::$item(value) => {
                        w.uint($code);
                        value.write(w);
                    })+
                }
            }
            fn read(r: &mut Reader) -> Result<Self, Malformed> {
                r.tuple(2)?;
                match r.uint()? {
                    $($code => Ok(Self::$item(Codec::read(r)?)),)+
                    _ => Err(Malformed),
                }
            }
        }
    };
}

/// Encoding of whole messages.
macro_rules! message {
    ($($name:ident)+) => { $(
        impl $name {
            pub fn encode(&self) -> Vec<u8> {
                let mut w = Writer::new();
                self.write(&mut w);
                w.finish()
            }

            pub fn decode(bytes: &[u8]) -> Result<Self, Malformed> {
                let mut r = Reader::new(bytes);
                let value = Self::read(&mut r)?;
                r.finish()?;
                Ok(value)
            }
        }
    )+ };
}

pub(crate) use {code, message, structure, variants};
