//! Encrypted files on the server: media and snapshots (specification, 6.2). A file is cut into parts of 1 MiB, each
//! encrypted by itself, so that any part can be fetched and checked alone. Parts cannot be reordered, dropped from the
//! end or moved to another file.

use alloc::vec::Vec;

use crate::crypto::{Error, sha256, stream_open, stream_seal};

/// Bytes of a file in every part but the last, which may be shorter.
pub const PART: usize = 1024 * 1024;
/// What encryption adds to a part.
pub const TAG: usize = 16;

/// The largest file. Telegram's are far smaller.
pub const MAX_SIZE: u64 = 1 << 40;

/// How many parts a file of `size` bytes has; an empty one has one as well.
pub fn parts(size: u64) -> u64 {
    size.div_ceil(PART as u64).max(1)
}

/// The size of an encrypted file; `size` is [`MAX_SIZE`] at most.
pub fn sealed_size(size: u64) -> u64 {
    size + parts(size) * TAG as u64
}

const DIGEST_DOMAIN: &[u8] = b"tghub-sync/v1/blob";

/// Encrypts part `index`, counted from 0. A key is for one file, written once: a file that has changed needs a new
/// key. `context` says what the file is.
pub fn seal(key: &[u8; 32], context: &[u8], index: u32, last: bool, data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() > PART || (!last && data.len() != PART) {
        return Err(Error::Length);
    }
    stream_seal(key, index, last, context, data)
}

/// Opens a part. `last`: whether nothing follows it by the size of the file; if that is not true, this fails.
pub fn open(key: &[u8; 32], context: &[u8], index: u32, last: bool, sealed: &[u8]) -> Result<Vec<u8>, Error> {
    if sealed.len() > PART + TAG || (!last && sealed.len() != PART + TAG) {
        return Err(Error::Length);
    }
    stream_open(key, index, last, context, sealed)
}

/// Identifies an encrypted file by all its parts in order. A tag alone would not: who has the key can make another part
/// with the same one.
#[derive(Debug, Clone, Default)]
pub struct Digest(Vec<u8>);

impl Digest {
    pub fn add(&mut self, sealed: &[u8]) {
        self.0.extend_from_slice(&sha256(sealed));
    }

    pub fn finish(&self) -> [u8; 32] {
        sha256(&[DIGEST_DOMAIN, &self.0].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::xchacha_seal;
    use std::vec;

    #[test]
    fn parts_keep_their_place() {
        let (key, context) = ([1; 32], b"file");
        let whole = vec![7; PART];
        let first = seal(&key, context, 0, false, &whole).unwrap();
        let second = seal(&key, context, 1, true, b"end").unwrap();
        assert_eq!((first.len(), second.len()), (PART + TAG, 3 + TAG));
        assert_eq!(open(&key, context, 0, false, &first), Ok(whole.clone()));
        assert_eq!(open(&key, context, 1, true, &second), Ok(b"end".to_vec()));
        // As the last one, though more follows; in another place; in another file; under another key.
        assert_eq!(open(&key, context, 0, true, &first), Err(Error::Aead));
        assert_eq!(open(&key, context, 0, true, &second), Err(Error::Aead));
        assert_eq!(open(&key, b"other", 1, true, &second), Err(Error::Aead));
        assert_eq!(open(&[2; 32], context, 1, true, &second), Err(Error::Aead));
        assert_eq!(open(&key, context, 1, false, &second), Err(Error::Length));
        assert_eq!(seal(&key, context, 0, false, b"short"), Err(Error::Length));
        assert_eq!(seal(&key, context, 0, true, &vec![0; PART + 1]), Err(Error::Length));
    }

    #[test]
    fn sizes() {
        let part = PART as u64;
        let count = [0, 1, part - 1, part, part + 1, 2 * part].map(parts);
        assert_eq!(count, [1, 1, 1, 1, 2, 2]);
        assert_eq!(sealed_size(part + 3), part + 3 + 32);
    }

    // Fixes the construction: the nonce is 19 zeros, the number of the part and whether it is the last.
    #[test]
    fn the_nonce() {
        let mut nonce = [0; 24];
        nonce[19..].copy_from_slice(&[0, 0, 1, 2, 1]);
        let expected = xchacha_seal(&[1; 32], &nonce, b"file", b"end").unwrap();
        assert_eq!(seal(&[1; 32], b"file", 0x102, true, b"end"), Ok(expected));
    }

    #[test]
    fn a_digest_is_of_all_parts_in_order() {
        let of = |parts: &[&[u8]]| {
            let mut digest = Digest::default();
            parts.iter().for_each(|part| digest.add(part));
            digest.finish()
        };
        assert_ne!(of(&[b"a", b"b"]), of(&[b"b", b"a"]));
        assert_ne!(of(&[b"a", b"b"]), of(&[b"ab"]));
        assert_ne!(of(&[b"a"]), of(&[b"a", b""]));
    }
}
