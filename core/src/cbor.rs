//! The subset of deterministic CBOR (RFC 8949, section 4.2.1) the protocol uses: unsigned integers, byte and text
//! strings, arrays and null, all of definite length with the shortest head. Structures are arrays with a fixed
//! number of items, so there are no field names to confuse and no unknown field to skip.
//!
//! The reader accepts exactly what the writer produces: a value has one encoding, and hashes and signatures over
//! encoded bytes are unambiguous. It never allocates by a length it has not checked against the input.

use alloc::vec::Vec;

/// The input is not the one deterministic encoding of the expected structure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

const UINT: u8 = 0;
const BYTES: u8 = 2;
const TEXT: u8 = 3;
const ARRAY: u8 = 4;
const NULL: u8 = 0xf6;

#[derive(Default)]
pub struct Writer {
    out: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    fn head(&mut self, major: u8, value: u64) {
        let major = major << 5;
        if value < 24 {
            self.out.push(major | value as u8);
        } else if value <= u8::MAX.into() {
            self.out.extend_from_slice(&[major | 24, value as u8]);
        } else if value <= u16::MAX.into() {
            self.out.push(major | 25);
            self.out.extend_from_slice(&(value as u16).to_be_bytes());
        } else if value <= u32::MAX.into() {
            self.out.push(major | 26);
            self.out.extend_from_slice(&(value as u32).to_be_bytes());
        } else {
            self.out.push(major | 27);
            self.out.extend_from_slice(&value.to_be_bytes());
        }
    }

    pub fn uint(&mut self, value: u64) -> &mut Self {
        self.head(UINT, value);
        self
    }

    pub fn bytes(&mut self, value: &[u8]) -> &mut Self {
        self.head(BYTES, value.len() as u64);
        self.out.extend_from_slice(value);
        self
    }

    pub fn text(&mut self, value: &str) -> &mut Self {
        self.head(TEXT, value.len() as u64);
        self.out.extend_from_slice(value.as_bytes());
        self
    }

    /// Starts an array of `len` items; the caller writes them next.
    pub fn array(&mut self, len: usize) -> &mut Self {
        self.head(ARRAY, len as u64);
        self
    }

    pub fn null(&mut self) -> &mut Self {
        self.out.push(NULL);
        self
    }

    pub fn finish(self) -> Vec<u8> {
        self.out
    }
}

#[derive(Clone)]
pub struct Reader<'a> {
    input: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Malformed> {
        let (taken, rest) = self.input.split_at_checked(len).ok_or(Malformed)?;
        self.input = rest;
        Ok(taken)
    }

    fn head(&mut self, major: u8) -> Result<u64, Malformed> {
        match self.any_head()? {
            (found, value) if found == major => Ok(value),
            _ => Err(Malformed),
        }
    }

    fn any_head(&mut self) -> Result<(u8, u64), Malformed> {
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 0x1f);
        if info < 24 {
            return Ok((major, info.into()));
        }
        let size = match info {
            24..=27 => 1usize << (info - 24),
            _ => return Err(Malformed),
        };
        let value = self.take(size)?.iter().fold(0u64, |value, byte| value << 8 | u64::from(*byte));
        // The shortest head only: a value that fits the previous size is malformed here.
        let least = if size == 1 { 24 } else { 1u64 << (size * 4) };
        if value < least { Err(Malformed) } else { Ok((major, value)) }
    }

    pub fn uint(&mut self) -> Result<u64, Malformed> {
        self.head(UINT)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], Malformed> {
        let len = usize::try_from(self.head(BYTES)?).map_err(|_| Malformed)?;
        self.take(len)
    }

    pub fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Malformed> {
        self.bytes()?.try_into().map_err(|_| Malformed)
    }

    pub fn text(&mut self) -> Result<&'a str, Malformed> {
        let len = usize::try_from(self.head(TEXT)?).map_err(|_| Malformed)?;
        core::str::from_utf8(self.take(len)?).map_err(|_| Malformed)
    }

    /// Length of an array. Every item takes at least one byte, so a length beyond the rest of the input is refused
    /// here, before a caller loops over it.
    pub fn array(&mut self) -> Result<usize, Malformed> {
        let len = usize::try_from(self.head(ARRAY)?).map_err(|_| Malformed)?;
        if len > self.input.len() { Err(Malformed) } else { Ok(len) }
    }

    /// An array that must have exactly `len` items.
    pub fn tuple(&mut self, len: usize) -> Result<(), Malformed> {
        if self.array()? == len { Ok(()) } else { Err(Malformed) }
    }

    /// Consumes a null if it is next; otherwise leaves the input alone.
    pub fn null(&mut self) -> bool {
        let found = self.input.first() == Some(&NULL);
        if found {
            self.input = &self.input[1..];
        }
        found
    }

    /// Passes over one value, whatever it is.
    pub fn skip(&mut self) -> Result<(), Malformed> {
        // Counted rather than called again for what is inside, so that depth costs nothing.
        let mut left: u64 = 1;
        while left > 0 {
            left -= 1;
            if self.null() {
                continue;
            }
            match self.any_head()? {
                (UINT, _) => {}
                (major @ (BYTES | TEXT), len) => {
                    let value = self.take(usize::try_from(len).map_err(|_| Malformed)?)?;
                    if major == TEXT && core::str::from_utf8(value).is_err() {
                        return Err(Malformed);
                    }
                }
                (ARRAY, len) if len <= self.input.len() as u64 => left += len,
                _ => return Err(Malformed),
            }
        }
        Ok(())
    }

    /// The whole input must have been read.
    pub fn finish(self) -> Result<(), Malformed> {
        if self.input.is_empty() { Ok(()) } else { Err(Malformed) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uint(value: u64) -> Vec<u8> {
        let mut writer = Writer::new();
        writer.uint(value);
        writer.finish()
    }

    // RFC 8949, appendix A.
    #[test]
    fn rfc_vectors() {
        for (value, bytes) in [
            (0, &[0x00][..]),
            (23, &[0x17]),
            (24, &[0x18, 0x18]),
            (100, &[0x18, 0x64]),
            (1000, &[0x19, 0x03, 0xe8]),
            (1_000_000, &[0x1a, 0x00, 0x0f, 0x42, 0x40]),
            (1_000_000_000_000, &[0x1b, 0x00, 0x00, 0x00, 0xe8, 0xd4, 0xa5, 0x10, 0x00]),
            (u64::MAX, &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        ] {
            assert_eq!(uint(value), bytes);
            assert_eq!(Reader::new(bytes).uint(), Ok(value));
        }
        let mut writer = Writer::new();
        writer.array(3).bytes(&[1, 2, 3, 4]).text("\u{fc}").null();
        let bytes = writer.finish();
        assert_eq!(bytes, [0x83, 0x44, 1, 2, 3, 4, 0x62, 0xc3, 0xbc, 0xf6]);
        let mut reader = Reader::new(&bytes);
        reader.tuple(3).unwrap();
        assert_eq!(reader.fixed::<4>(), Ok([1, 2, 3, 4]));
        assert!(!reader.null());
        assert_eq!(reader.text(), Ok("\u{fc}"));
        assert!(reader.null());
        reader.finish().unwrap();
    }

    #[test]
    fn boundaries_round_trip() {
        for bits in [5, 8, 16, 32, 63] {
            for value in [(1u64 << bits) - 1, 1 << bits, (1 << bits) + 1] {
                assert_eq!(Reader::new(&uint(value)).uint(), Ok(value));
            }
        }
    }

    #[test]
    fn any_value_can_be_passed_over() {
        let mut writer = Writer::new();
        writer.array(4).uint(u64::MAX).array(2).bytes(&[1, 2]).text("\u{fc}").array(0).null().uint(7);
        let bytes = writer.finish();
        let mut reader = Reader::new(&bytes);
        assert_eq!((reader.skip(), reader.uint()), (Ok(()), Ok(7)));
        for index in 0..bytes.len() - 1 {
            assert_eq!(Reader::new(&bytes[..index]).skip(), Err(Malformed));
        }
        let deep = [&[0x81; 1_000_000][..], &[0]].concat();
        assert_eq!(Reader::new(&deep).skip(), Ok(()));
        for bytes in
            [&[0x18, 0x17][..], &[0x20], &[0x61, 0xff], &[0xf5], &[0xa0], &[0x9b, 0xff, 0, 0, 0, 0, 0, 0, 0]]
        {
            assert_eq!(Reader::new(bytes).skip(), Err(Malformed), "{bytes:02x?}");
        }
    }

    #[test]
    fn rejects_other_encodings() {
        for bytes in [
            &[0x18, 0x17][..],               // 23 in two bytes
            &[0x19, 0x00, 0xff],             // 255 in three
            &[0x1a, 0x00, 0x00, 0xff, 0xff], // 65535 in five
            &[0x1b, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff],
            &[0x1c],       // reserved
            &[0x1f],       // indefinite
            &[0x20],       // negative
            &[0x19, 0x01], // truncated
            &[],
        ] {
            assert_eq!(Reader::new(bytes).uint(), Err(Malformed), "{bytes:02x?}");
        }
        assert_eq!(Reader::new(&[0x5f, 0x41, 0x00, 0xff]).bytes(), Err(Malformed)); // indefinite string
        assert_eq!(Reader::new(&[0x42, 0x00]).bytes(), Err(Malformed)); // longer than the input
        assert_eq!(Reader::new(&[0x61, 0xff]).text(), Err(Malformed)); // not UTF-8
        assert_eq!(Reader::new(&[0x9a, 0xff, 0xff, 0xff, 0xff]).array(), Err(Malformed)); // 4 billion items
        assert_eq!(Reader::new(&[0x00]).finish(), Err(Malformed)); // trailing bytes
    }
}
