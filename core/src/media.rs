//! Media files on the server and their keys (specification, 6.4.3).
//!
//! Every file has its own random key. The server keeps that key beside the file, encrypted with a key of the scope's
//! epoch, and hands it out only for a file being opened. So a device that is removed does not have the keys of files it
//! did not open, and encrypting those few bytes anew in the next epoch shuts it out of them. That holds as long as the
//! server does what it is asked to: one that kept the old encrypted keys and gives them to that device opens the files.

use alloc::vec::Vec;
use zeroize::Zeroizing;

use crate::blob;
use crate::cbor::Writer;
use crate::chain::Id;
use crate::crypto::{Error, xchacha_open, xchacha_seal};
use crate::keys::{Purpose, Scope, Secret, scope_key};

const KEY_DOMAIN: &[u8] = b"tghub-sync/v1/media-key";
const FILE_DOMAIN: &[u8] = b"tghub-sync/v1/media";
/// An encrypted key: the nonce, 32 bytes, the tag.
pub const WRAPPED: usize = 24 + 32 + 16;

/// A file on the server. The server says in which epoch its key is encrypted now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place {
    pub account: Id,
    pub scope: Scope,
    /// Random and new for every upload.
    pub blob: Id,
}

impl Place {
    fn context(&self, domain: &[u8], epoch: Option<u32>) -> Vec<u8> {
        let mut w = Writer::new();
        w.array(3 + usize::from(epoch.is_some()));
        w.bytes(&self.account).uint(self.scope.code()).bytes(&self.blob);
        if let Some(epoch) = epoch {
            w.uint(epoch.into());
        }
        [domain, &w.finish()].concat()
    }

    /// Encrypts the key of the file with the secret of `epoch`. `nonce`: fresh random bytes.
    pub fn wrap(
        &self,
        secret: &[u8; 32],
        epoch: u32,
        nonce: [u8; 24],
        key: &[u8; 32],
    ) -> Result<[u8; WRAPPED], Error> {
        let wrapping = scope_key(secret, self.scope, epoch, Purpose::MediaKey);
        let sealed = xchacha_seal(&wrapping, &nonce, &self.context(KEY_DOMAIN, Some(epoch)), key)?;
        [&nonce[..], &sealed].concat().try_into().map_err(|_| Error::Aead)
    }

    pub fn unwrap(&self, secret: &[u8; 32], epoch: u32, wrapped: &[u8; WRAPPED]) -> Result<Secret, Error> {
        let wrapping = scope_key(secret, self.scope, epoch, Purpose::MediaKey);
        let (nonce, sealed) = wrapped.split_first_chunk::<24>().ok_or(Error::Aead)?;
        let opened = xchacha_open(&wrapping, nonce, &self.context(KEY_DOMAIN, Some(epoch)), sealed)?;
        let opened = Zeroizing::new(opened);
        Ok(Zeroizing::new(opened.as_slice().try_into().map_err(|_| Error::Aead)?))
    }

    /// Encrypts part `index` of the file: [`blob::PART`] bytes, the last one the rest.
    pub fn seal(&self, key: &[u8; 32], index: u32, last: bool, data: &[u8]) -> Result<Vec<u8>, Error> {
        blob::seal(key, &self.context(FILE_DOMAIN, None), index, last, data)
    }

    /// Opens any part by itself. Once the file is complete, compare its SHA-256 with [`crate::record::File::content`]:
    /// until then a removed device that knows the key could, together with the server, have replaced the file.
    pub fn open(&self, key: &[u8; 32], index: u32, last: bool, sealed: &[u8]) -> Result<Vec<u8>, Error> {
        blob::open(key, &self.context(FILE_DOMAIN, None), index, last, sealed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLACE: Place = Place { account: [1; 16], scope: Scope::Main, blob: [2; 16] };
    const SECRET: [u8; 32] = [3; 32];
    const KEY: [u8; 32] = [4; 32];

    #[test]
    fn keys_belong_to_one_file_and_epoch() {
        let wrapped = PLACE.wrap(&SECRET, 5, [6; 24], &KEY).unwrap();
        assert_eq!(PLACE.unwrap(&SECRET, 5, &wrapped).as_deref(), Ok(&KEY));
        assert_eq!(PLACE.unwrap(&SECRET, 6, &wrapped), Err(Error::Aead));
        assert_eq!(PLACE.unwrap(&[0; 32], 5, &wrapped), Err(Error::Aead));
        for other in [
            Place { account: [0; 16], ..PLACE },
            Place { scope: Scope::Sensitive, ..PLACE },
            Place { blob: [0; 16], ..PLACE },
        ] {
            assert_eq!(other.unwrap(&SECRET, 5, &wrapped), Err(Error::Aead));
        }
        for index in 0..WRAPPED {
            let mut changed = wrapped;
            changed[index] ^= 1;
            assert_eq!(PLACE.unwrap(&SECRET, 5, &changed), Err(Error::Aead));
        }
    }

    /// After a removal the key is encrypted anew; the file stays as it is.
    #[test]
    fn a_new_epoch_needs_no_new_file() {
        let sealed = PLACE.seal(&KEY, 0, true, b"photo").unwrap();
        let old = PLACE.wrap(&SECRET, 0, [6; 24], &KEY).unwrap();
        let key = PLACE.unwrap(&SECRET, 0, &old).unwrap();
        let new = PLACE.wrap(&[8; 32], 1, [7; 24], &key).unwrap();
        assert_eq!(PLACE.unwrap(&SECRET, 1, &new), Err(Error::Aead));
        let key = PLACE.unwrap(&[8; 32], 1, &new).unwrap();
        assert_eq!(PLACE.open(&key, 0, true, &sealed), Ok(b"photo".to_vec()));
        let other = Place { blob: [0; 16], ..PLACE };
        assert_eq!(other.open(&key, 0, true, &sealed), Err(Error::Aead));
    }
}
