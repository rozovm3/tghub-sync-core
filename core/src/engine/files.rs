//! Files: media and snapshots, part by part. The engine never holds more than one part of a media file; the client
//! reads and writes the rest.
//!
//! An upload is one pass over the file: every part is encrypted, also those the server has already, because the server
//! wants the hash of the whole. After a restart the pass begins again, but only missing parts are sent.

use alloc::vec::Vec;

use super::logs::Room;
use super::logs::SPARE_RANDOM;
use super::*;
use crate::api::{
    BeginBlob, Blob, BlobKey, CommitBlob, FileKey, Keep, ListBlobs, MAX_IDS, OldKeys, PartOf, PutPart,
};
use crate::blob::{PART as PART_SIZE, parts, sealed_size};
use crate::cbor::Malformed;
use crate::chain::Hash;
use crate::crypto::{Hasher, sha256};
use crate::media::Place;
use crate::merge::rank;
use crate::record::{Body, Broken, Evict, File, Target};

/// The most files [`Call::Keep`] may name.
const MAX_KEPT: usize = 100_000;

/// How far a pass over a file has come.
#[derive(Default)]
pub(super) struct Pass {
    /// What the server has not got. `None`: ask.
    missing: Option<BTreeSet<u32>>,
    index: u32,
    sealed: Hasher,
    content: Hasher,
    /// Encrypted, to be sent.
    part: Option<Vec<u8>>,
}

impl Pass {
    /// Takes the next part. It is sent only if the server has not got it.
    fn add(&mut self, sealed: Vec<u8>) {
        self.sealed.add(&sealed);
        if self.missing.as_ref().is_some_and(|missing| missing.contains(&self.index)) {
            self.part = Some(sealed);
        } else {
            self.index += 1;
        }
    }
}

#[derive(Default)]
pub(super) struct Sending {
    pub row: Option<UploadRow>,
    pub key: Option<Secret>,
    /// Of the parts encrypted so far: encrypting other contents under the same key and number would break it.
    pub hashes: BTreeMap<u32, Hash>,
    pass: Pass,
}

pub(super) struct Receiving {
    row: DownloadRow,
    key: Option<Secret>,
    index: u32,
    content: Hasher,
    /// Some of it was read back from the client.
    resumed: bool,
    /// The last one asked for goes first: somebody is looking at it.
    order: u64,
    /// Asked for meanwhile for other messages with the same file. They come after it, each from the beginning: what has
    /// come belongs to the first one.
    waiting: Vec<(Scope, File)>,
}

impl Receiving {
    pub fn new(row: DownloadRow) -> Self {
        Self {
            row,
            key: None,
            index: 0,
            content: Hasher::default(),
            resumed: false,
            order: 0,
            waiting: Vec::new(),
        }
    }
}

/// The files on the server, being listed.
#[derive(Default)]
pub(super) struct Listed {
    after: Option<Id>,
    here: BTreeSet<Id>,
}

/// Going through the keys of files.
#[derive(Default)]
pub(super) struct Rewrap {
    after: Option<Id>,
    last: Id,
    put: Vec<BlobKey>,
    /// Those that open nothing.
    wrong: BTreeSet<Id>,
}

/// Offset and length of a part.
fn piece(size: u64, index: u32) -> (u64, u32) {
    let offset = u64::from(index) * PART_SIZE as u64;
    (offset, size.saturating_sub(offset).min(PART_SIZE as u64) as u32)
}

/// A number smaller than the other one, made of a random one: of two files of the same size that one counts. As it is
/// if there are hardly any smaller ones left.
fn below(mut blob: Id, other: &Id) -> Id {
    if let Some(place) = other[..8].iter().position(|byte| *byte > 0) {
        blob[..place].fill(0);
        blob[place] %= other[place];
    }
    blob
}

fn is_last(size: u64, index: u32) -> bool {
    u64::from(index) + 1 >= parts(size)
}

impl Engine {
    // ------------------------------------------------------------ commands

    pub(super) fn upload(&mut self, at: &mut Moment, upload: Upload) -> Result<(), Error> {
        let Upload { scope, target, size, content, again } = upload;
        if !self.started()?.is_member(&self.id(), scope) {
            return Err(Error::Scope);
        }
        let mut file = File { target: target.clone(), blob: at.random.take(), size, content };
        if !Body::File(file.clone()).valid() || parts(size) > u64::from(u32::MAX) {
            return Err(Error::Invalid);
        }
        let state = &self.states[scope as usize];
        if state.is_moot(&Body::File(file.clone())) || state.has_erased_file(&target) {
            return Ok(());
        }
        let there = state.file_of(&target);
        if there.is_some() && !again {
            return Ok(());
        }
        // It stays until the new one is there: that one may never come. Then all devices take the new one, and the old
        // one leaves the server a week later, like all whose place another upload has taken.
        let old = there.filter(|(_, stored)| *stored).map(|(old, _)| old.clone());
        let wins = |file: &File| old.as_ref().is_none_or(|old| rank(file) > rank(old));
        // Also those the old one has replaced: they count again without it.
        let uploads: Vec<File> = state.uploads_of(&target).cloned().collect();
        if let Some(least) = uploads.iter().filter(|file| file.size == size).map(|file| file.blob).min() {
            file.blob = below(file.blob, &least);
        }
        let same = |row: &UploadRow| row.target == target && row.scope == scope;
        let running = self.uploads.iter().find(|(_, upload)| upload.row.as_ref().is_some_and(same));
        if let Some((blob, running)) = running.map(|(blob, upload)| (*blob, upload.row.clone())) {
            let same = running.is_some_and(|row| row.content == content && row.size == size);
            if same && wins(&File { blob, ..file.clone() }) {
                return Ok(());
            }
            self.drop_upload(blob);
        }
        // The same picture in another chat.
        let known = self.states[scope as usize].stored_content(&content);
        let known = known.filter(|known| known.size == size && wins(known)).map(|known| known.blob);
        file.blob = known.unwrap_or(file.blob);
        // The other way round a smaller one would never count. What another message uses stays there, but for the old one.
        let surplus = self.states[scope as usize].surplus_blobs();
        let goes = |other: &&File| old.as_ref() == Some(*other) || surplus.contains(&other.blob);
        let larger = uploads.iter().filter(|other| rank(other) > rank(&file)).filter(goes);
        let larger: Vec<Id> = larger.map(|other| other.blob).collect();
        if !larger.is_empty() {
            larger.iter().for_each(|blob| self.delete_blob(*blob));
            self.write(at.now, scope, Body::Evict(Evict { blobs: larger }));
        }
        if known.is_some() {
            self.write(at.now, scope, Body::File(file.clone()));
            self.event(Event::Uploaded(file));
            return Ok(());
        }
        let (row_, key) = (UploadRow { scope, target, size, content }, Secret::new(at.random.take()));
        self.put(row(UPLOAD, &[&file.blob]), encoded(&row_));
        self.put_secret(row(FILE_KEY, &[&file.blob]), &key[..]);
        self.uploads.insert(file.blob, Sending { row: Some(row_), key: Some(key), ..Sending::default() });
        Ok(())
    }

    /// The key of an upload was lost with the store it was in: begins it again with another one.
    pub(super) fn upload_anew(&mut self, at: &mut Moment) {
        while at.random.left.len() >= SPARE_RANDOM && self.started().is_ok() {
            let Some(UploadRow { scope, target, size, content }) = self.keyless.pop() else { return };
            // What is there may be what it was to replace. A larger one has come since.
            let larger = |(file, stored): (&File, bool)| stored && file.size > size;
            let again = !self.states[scope as usize].file_of(&target).is_some_and(larger);
            // It is an error if this device has left the scope: then nobody waits for it.
            let _ = self.upload(at, Upload { scope, target, size, content, again });
        }
    }

    pub(super) fn download(&mut self, Download { scope, file }: Download) -> Result<(), Error> {
        self.started()?;
        if !Body::File(file.clone()).valid() || parts(file.size) > u64::from(u32::MAX) {
            return Err(Error::Invalid);
        }
        let order = self.next_task;
        self.next_task += 1;
        if let Some(known) = self.downloads.get_mut(&file.blob) {
            known.order = order;
            if known.row.file.target != file.target && !known.waiting.contains(&(scope, file.clone())) {
                known.waiting.push((scope, file));
            }
            return Ok(());
        }
        self.begin_download(order, scope, file, Vec::new());
        Ok(())
    }

    fn begin_download(&mut self, order: u64, scope: Scope, file: File, waiting: Vec<(Scope, File)>) {
        let blob = file.blob;
        let download = Receiving { order, waiting, ..Receiving::new(DownloadRow { scope, file, done: 0 }) };
        self.put(row(DOWNLOAD, &[&blob]), encoded(&download.row));
        self.downloads.insert(blob, download);
    }

    pub(super) fn cancel(&mut self, target: &Target) {
        let of = |upload: &Sending| upload.row.as_ref().is_some_and(|row| row.target == *target);
        let uploads: Vec<Id> = self.uploads.iter().filter(|(_, u)| of(u)).map(|(blob, _)| *blob).collect();
        uploads.into_iter().for_each(|blob| self.drop_upload(blob));
        self.downloads
            .values_mut()
            .for_each(|download| download.waiting.retain(|(_, file)| file.target != *target));
        let of = |download: &Receiving| download.row.file.target == *target;
        let downloads: Vec<Id> = self.downloads.iter().filter(|(_, d)| of(d)).map(|(blob, _)| *blob).collect();
        downloads.into_iter().for_each(|blob| self.drop_download(blob));
    }

    pub(super) fn drop_upload(&mut self, blob: Id) {
        let Some(upload) = self.uploads.remove(&blob) else { return };
        self.delete(row(UPLOAD, &[&blob]), Class::Plain);
        self.delete(row(FILE_KEY, &[&blob]), Class::Secret);
        for index in upload.hashes.keys() {
            self.delete(row(PART, &[&blob, &index.to_be_bytes()]), Class::Plain);
        }
    }

    /// Whoever waits for the same file comes next.
    fn drop_download(&mut self, blob: Id) {
        let Some(Receiving { order, mut waiting, .. }) = self.downloads.remove(&blob) else { return };
        self.delete(row(DOWNLOAD, &[&blob]), Class::Plain);
        // An answer that is still to come is not for the next one: another task takes the place of this.
        let lane = &mut self.lanes[FILES];
        let of = |job: &Job| matches!(job, Job::GetKey(id) | Job::GetPart(id) | Job::ReadBack(id) if *id == blob);
        lane.idle |= lane.busy.as_ref().is_some_and(|(_, job, _)| of(job));
        if !waiting.is_empty() {
            let (scope, file) = waiting.remove(0);
            self.begin_download(order, scope, file, waiting);
        }
    }

    fn fail_upload(&mut self, blob: Id, reason: FileFailure) {
        let target = self.uploads.get(&blob).and_then(|upload| upload.row.as_ref()).map(|row| row.target.clone());
        self.drop_upload(blob);
        if let Some(target) = target {
            self.event(Event::FileFailed(FileFailed { target, reason }));
        }
    }

    fn fail_download(&mut self, blob: Id, reason: FileFailure) {
        let target = self.downloads.get(&blob).map(|download| download.row.file.target.clone());
        self.drop_download(blob);
        if let Some(target) = target {
            self.event(Event::FileFailed(FileFailed { target, reason }));
        }
    }

    pub(super) fn delete_blob(&mut self, blob: Id) {
        if self.deletes.insert(blob) {
            self.put(row(DELETE, &[&blob]), Vec::new());
        }
    }

    // ------------------------------------------------------------ the lane of files

    /// What somebody waits for first, then snapshots, then uploads.
    pub(super) fn next_for_files(&mut self, at: &mut Moment) -> Option<(Job, Ask)> {
        if !self.session.as_ref()?.confirmed {
            return None;
        }
        if let Some((blob, download)) = self.downloads.iter().max_by_key(|(_, download)| download.order) {
            return Some(self.next_of_download(*blob, download));
        }
        if let Some(writing) = self.writing.first_mut() {
            let (blob, pass) = (writing.blob, &mut writing.pass);
            // Its parts are here already.
            while pass.missing.is_some() && pass.part.is_none() && (pass.index as usize) < writing.parts.len() {
                pass.add(writing.parts[pass.index as usize].clone());
            }
            let size = writing.parts.iter().map(|part| part.len() as u64).sum();
            let writing = self.writing.first()?;
            return Some(self.next_of_pass(blob, &writing.pass, size).unwrap_or_else(|| {
                let sha256 = writing.pass.sealed.clone().finish();
                (Job::Commit(blob), Ask::Call(Call::CommitBlob(CommitBlob { blob, sha256, key: None })))
            }));
        }
        if !self.uploads_allowed {
            return None;
        }
        let largest = self.no_room.filter(|(_, until)| *until > at.now).map_or(u64::MAX, |(size, _)| size - 1);
        let fits = |upload: &Sending| upload.row.as_ref().is_some_and(|row| sealed_size(row.size) <= largest);
        let blob = loop {
            let (blob, upload) = self.uploads.iter().find(|(_, upload)| fits(upload))?;
            let (blob, row) = (*blob, upload.row.as_ref()?);
            if let Some(next) = self.next_of_pass(blob, &upload.pass, sealed_size(row.size)) {
                return Some(next);
            }
            if !is_done(&upload.pass, row.size) {
                let (offset, length) = piece(row.size, upload.pass.index);
                let read = ReadPart { upload: Some(row.target.clone()), blob, offset, length };
                return Some((Job::ReadPart(blob), Ask::Read(read)));
            }
            if upload.pass.content.clone().finish() == row.content {
                break blob;
            }
            // It has changed since the client took its hash.
            self.fail_upload(blob, FileFailure::Wrong);
        };
        self.commit(at, blob)
    }

    /// What to send of a pass; `None`: the next part is needed, or there is none.
    fn next_of_pass(&self, blob: Id, pass: &Pass, size: u64) -> Option<(Job, Ask)> {
        if pass.missing.is_none() {
            return Some((Job::Begin(blob), Ask::Call(Call::BeginBlob(BeginBlob { blob, size }))));
        }
        let part = PutPart { blob, index: pass.index, part: pass.part.clone()? };
        Some((Job::PutPart(blob), Ask::Call(Call::PutPart(part))))
    }

    fn commit(&self, at: &mut Moment, blob: Id) -> Option<(Job, Ask)> {
        let upload = self.uploads.get(&blob)?;
        let (row, chain) = (upload.row.as_ref()?, self.chain.as_ref()?);
        // `None`: a new epoch is due. The key waits for it.
        let epoch = chain.epoch(row.scope)?;
        let secret = self.secrets.get(&(row.scope, epoch))?;
        let place = Place { account: chain.account, scope: row.scope, blob };
        let wrapped = place.wrap(secret, epoch, at.random.take(), upload.key.as_ref()?).ok()?;
        let (sha256, key) = (upload.pass.sealed.clone().finish(), Some(FileKey { epoch, wrapped }));
        Some((Job::Commit(blob), Ask::Call(Call::CommitBlob(CommitBlob { blob, sha256, key }))))
    }

    fn pass_of(&mut self, blob: Id) -> Option<&mut Pass> {
        let snapshot =
            self.writing.iter_mut().find(|writing| writing.blob == blob).map(|writing| &mut writing.pass);
        snapshot.or_else(|| self.uploads.get_mut(&blob).map(|upload| &mut upload.pass))
    }

    pub(super) fn begun(&mut self, now: u64, blob: Id, upload: api::Upload) {
        match upload {
            // The answer to the last call was lost.
            api::Upload::Stored(()) => self.committed(now, blob),
            api::Upload::Missing(parts) => {
                if let Some(pass) = self.pass_of(blob) {
                    *pass = Pass { missing: Some(parts.into_iter().collect()), ..Pass::default() };
                }
            }
        }
    }

    pub(super) fn read_part(&mut self, blob: Id, data: Option<Vec<u8>>) -> bool {
        let Some(Sending { row: Some(upload), key: Some(key), hashes, pass }) = self.uploads.get_mut(&blob) else {
            return true;
        };
        let index = pass.index;
        let Some(data) = data.filter(|data| data.len() == piece(upload.size, index).1 as usize) else {
            self.fail_upload(blob, FileFailure::Unreadable);
            return true;
        };
        let hash = sha256(&data);
        let known = hashes.get(&index).copied();
        if known.is_some_and(|known| known != hash) {
            self.fail_upload(blob, FileFailure::Wrong);
            return true;
        }
        hashes.insert(index, hash);
        let account = self.me.as_ref().map_or([0; 16], |me| me.space);
        let place = Place { account, scope: upload.scope, blob };
        let Ok(sealed) = place.seal(key, index, is_last(upload.size, index), &data) else { return false };
        pass.content.add(&data);
        pass.add(sealed);
        if known.is_none() {
            self.put(row(PART, &[&blob, &index.to_be_bytes()]), encoded(&hash));
        }
        true
    }

    pub(super) fn part_put(&mut self, blob: Id) {
        if let Some(pass) = self.pass_of(blob) {
            pass.part = None;
            pass.index += 1;
        }
    }

    pub(super) fn committed(&mut self, now: u64, blob: Id) {
        if let Some(index) = self.writing.iter().position(|writing| writing.blob == blob) {
            let writing = self.writing.remove(index);
            return self.snapshot_stored(now, writing);
        }
        let Some(upload) = self.uploads.get(&blob).and_then(|upload| upload.row.clone()) else { return };
        self.drop_upload(blob);
        let UploadRow { scope, target, size, content } = upload;
        let file = File { target, blob, size, content };
        self.write(now, scope, Body::File(file.clone()));
        self.event(Event::Uploaded(file));
    }

    fn next_of_download(&self, blob: Id, download: &Receiving) -> (Job, Ask) {
        let index = download.index;
        if index < download.row.done {
            // What came before a restart has to go through the hash as well.
            let (offset, length) = piece(download.row.file.size, index);
            return (Job::ReadBack(blob), Ask::Read(ReadPart { upload: None, blob, offset, length }));
        }
        match download.key {
            None => (Job::GetKey(blob), Ask::Call(Call::GetKey(blob))),
            Some(_) => (Job::GetPart(blob), Ask::Call(Call::GetPart(PartOf { blob, index }))),
        }
    }

    pub(super) fn read_back(&mut self, now: u64, blob: Id, data: Option<Vec<u8>>) -> bool {
        let Some(download) = self.downloads.get_mut(&blob) else { return true };
        let length = piece(download.row.file.size, download.index).1 as usize;
        match data.filter(|data| data.len() == length) {
            Some(data) => {
                download.content.add(&data);
                download.index += 1;
                download.resumed = true;
            }
            // It has gone: from the beginning.
            None => {
                download.row.done = 0;
                (download.index, download.content) = (0, Hasher::default());
            }
        }
        self.finish_download(now, blob);
        true
    }

    pub(super) fn key_came(&mut self, now: u64, blob: Id, key: Option<FileKey>) {
        let Some(download) = self.downloads.get_mut(&blob) else { return };
        let Some(FileKey { epoch, wrapped }) = key else { return self.fail_download(blob, FileFailure::Gone) };
        let scope = download.row.scope;
        let account = self.me.as_ref().map_or([0; 16], |me| me.space);
        let secret = self.secrets.get(&(scope, epoch));
        let key = secret.and_then(|secret| Place { account, scope, blob }.unwrap(secret, epoch, &wrapped).ok());
        match (key, secret) {
            (Some(key), _) => download.key = Some(key),
            // The secret may only be missing here.
            (None, None) => self.fail_download(blob, FileFailure::Wrong),
            (None, Some(_)) => self.is_broken(now, blob),
        }
    }

    /// Nobody can open what is downloaded: another device may have the file.
    fn is_broken(&mut self, now: u64, blob: Id) {
        let Some(DownloadRow { scope, file, .. }) = self.downloads.get(&blob).map(|d| d.row.clone()) else {
            return;
        };
        self.fail_download(blob, FileFailure::Wrong);
        // The client may have asked for something else than what is there.
        if self.states[scope as usize].stored_files().any(|known| *known == file) {
            self.ask_for(now, &[blob].into());
        }
    }

    fn ask_for(&mut self, now: u64, blobs: &BTreeSet<Id>) {
        for (index, scope) in Scope::ALL.into_iter().enumerate() {
            let named: Vec<Id> = self.states[index].stored_blobs().intersection(blobs).copied().collect();
            for blobs in named.chunks(MAX_IDS) {
                self.write(now, scope, Body::Broken(Broken { blobs: blobs.to_vec() }));
            }
        }
    }

    pub(super) fn part_came(&mut self, now: u64, blob: Id, sealed: Vec<u8>) {
        let Some(download) = self.downloads.get_mut(&blob) else { return };
        let DownloadRow { scope, file, .. } = &download.row;
        let (index, size) = (download.index, file.size);
        let account = self.me.as_ref().map_or([0; 16], |me| me.space);
        let place = Place { account, scope: *scope, blob };
        let last = is_last(size, index);
        // More may follow the file itself, to be cut off, so its end need not be the last part.
        let open = |last| place.open(download.key.as_ref()?, index, last, &sealed).ok();
        let data = open(last).or_else(|| open(false).filter(|_| last));
        let (offset, length) = piece(size, index);
        let Some(mut data) = data.filter(|data| data.len() >= length as usize) else {
            return self.is_broken(now, blob);
        };
        data.truncate(length as usize);
        download.content.add(&data);
        download.index += 1;
        download.row.done = download.index;
        let saved = encoded(&download.row);
        self.put(row(DOWNLOAD, &[&blob]), saved);
        self.event(Event::Part(Part { blob, offset, data }));
        self.finish_download(now, blob);
    }

    fn finish_download(&mut self, now: u64, blob: Id) {
        let Some(download) = self.downloads.get(&blob) else { return };
        let file = &download.row.file;
        if u64::from(download.index) < parts(file.size) {
            return;
        }
        if download.content.clone().finish() != file.content {
            if !download.resumed {
                return self.is_broken(now, blob);
            }
            // The client may have lost some of what came before.
            let Some(download) = self.downloads.get_mut(&blob) else { return };
            (download.row.done, download.index, download.resumed) = (0, 0, false);
            download.content = Hasher::default();
            return;
        }
        let file = file.clone();
        self.drop_download(blob);
        self.event(Event::Downloaded(file));
    }

    pub(super) fn file_refused(&mut self, now: u64, job: Job, failure: Failure) {
        match (job, failure) {
            (Job::GetKey(blob) | Job::GetPart(blob), Failure::NotFound(()) | Failure::FileLost(())) => {
                self.fail_download(blob, FileFailure::Gone);
            }
            (Job::Begin(blob) | Job::PutPart(blob) | Job::Commit(blob), Failure::NoRoom(limit)) => {
                self.warn(Warning::NoRoom(limit));
                let until = now.saturating_add(HOUR);
                if self.writing.iter().any(|writing| writing.blob == blob) {
                    // By then there will be a better one.
                    self.writing.retain(|writing| writing.blob != blob);
                    self.snapshot_pause = until;
                } else if let Some(upload) = self.uploads.get_mut(&blob) {
                    upload.pass = Pass::default();
                    self.no_room = upload.row.as_ref().map(|row| (sealed_size(row.size), until));
                }
            }
            (Job::Commit(_), Failure::NeedChain(())) => {
                if let Some(session) = &mut self.session {
                    session.confirmed = false;
                }
                self.lanes[FILES].fail(now);
            }
            // The server has forgotten the upload, or has something else: another pass.
            (Job::PutPart(blob) | Job::Commit(blob), _) => {
                if let Some(pass) = self.pass_of(blob) {
                    *pass = Pass::default();
                }
                self.lanes[FILES].fail(now);
            }
            _ => self.lanes[FILES].fail(now),
        }
    }

    // ------------------------------------------------------------ in the lane of the space

    pub(super) fn next_file_call(&mut self) -> Option<(Job, Ask)> {
        // First the others must be able to learn why the files have gone.
        let removals = self.queue.keys().any(|(other, _)| !other);
        // Another message may have come to use one of them since. And if something is about to be taken back, whatever
        // had them deleted may be as well.
        if !self.deletes.is_empty() && self.meta.distrust.is_empty() {
            let used = self.stored_blobs();
            let used: Vec<Id> = self.deletes.intersection(&used).copied().collect();
            used.iter().for_each(|blob| self.spare(blob));
        }
        if !self.deletes.is_empty() && !removals && self.meta.distrust.is_empty() {
            let blobs: Vec<Id> = self.deletes.iter().take(MAX_IDS).copied().collect();
            return Some((Job::DeleteBlobs(blobs.clone()), Ask::Call(Call::DeleteBlobs(blobs))));
        }
        if self.meta.check_files {
            let after = self.listed.get_or_insert_default().after;
            return Some((Job::ListBlobs, Ask::Call(Call::Blobs(ListBlobs { after, lost: false }))));
        }
        if self.meta.check_keys || self.meta.rewrap {
            if let Some(next) = self.next_rewrap() {
                return Some(next);
            }
        }
        // Those that have been uploaded again since have another number.
        let broken = core::mem::take(&mut self.meta.broken).into_iter().collect();
        self.files_missing(&broken);
        // Only a device that knows everything can tell what is needed.
        self.meta.tidy &= self.sees_all();
        // With what does not count it is not known which files are needed.
        if self.meta.tidy && !self.must_rebuild() && self.meta.distrust.is_empty() {
            let mut blobs = self.needed_blobs();
            blobs.extend(self.uploads.keys().chain(self.kept.keys()));
            if blobs.len() <= MAX_KEPT {
                let keep = Keep { read: self.read_so_far(), blobs: blobs.into_iter().collect() };
                return Some((Job::Keep, Ask::Call(Call::Keep(keep))));
            }
            self.meta.tidy = false;
        }
        self.usage.then_some((Job::Usage, Ask::Call(Call::Usage(()))))
    }

    fn spare(&mut self, blob: &Id) {
        self.deletes.remove(blob);
        self.delete(row(DELETE, &[blob]), Class::Plain);
    }

    pub(super) fn deleted(&mut self, blobs: &[Id]) {
        blobs.iter().for_each(|blob| self.spare(blob));
        // Try again what had no room.
        (self.room, self.no_room) = (Room::Free, None);
        self.told.warnings.retain(|warning| !matches!(warning, Warning::NoRoom(_)));
    }

    /// An empty page is the end of the list.
    pub(super) fn blobs_listed(&mut self, blobs: Vec<Blob>) {
        let Some(listed) = &mut self.listed else { return };
        // In order, so that it comes to an end.
        if let Some(last) = blobs.last().filter(|last| Some(last.blob) > listed.after) {
            listed.after = Some(last.blob);
            listed.here.extend(blobs.iter().filter(|blob| !blob.lost).map(|blob| blob.blob));
            return;
        }
        let here = core::mem::take(&mut listed.here);
        self.listed = None;
        self.meta.check_files = false;
        let gone = self.stored_blobs().difference(&here).copied().collect();
        self.files_missing(&gone);
    }

    /// Files that envelopes of this device speak of and the server has not got.
    pub(super) fn files_absent(&mut self, absent: &[Id]) {
        self.files_missing(&absent.iter().copied().collect());
    }

    fn files_missing(&mut self, blobs: &BTreeSet<Id>) {
        if !blobs.is_empty() {
            let files = self.files_named(blobs);
            self.out.events.extend(files.into_iter().map(Event::Missing));
        }
    }

    /// `None`: what does not count has to go first.
    fn next_rewrap(&mut self) -> Option<(Job, Ask)> {
        if self.must_rebuild() || !self.meta.distrust.is_empty() {
            return None;
        }
        let rewrap = self.rewrap.get_or_insert_default();
        if !rewrap.put.is_empty() {
            return Some((Job::PutKeys(rewrap.last), Ask::Call(Call::PutKeys(rewrap.put.clone()))));
        }
        let chain = self.chain.as_ref()?;
        let newest = || Scope::ALL.iter().filter_map(|scope| chain.epoch(*scope)).max();
        let before = if self.meta.check_keys { u32::MAX } else { newest()? };
        Some((Job::OldKeys, Ask::Call(Call::OldKeys(OldKeys { before, after: rewrap.after }))))
    }

    /// Keys have come: finds those that open nothing and encrypts the rest with the newest secret, if they are to be.
    pub(super) fn wrap_anew(&mut self, at: &mut Moment, keys: Vec<BlobKey>) {
        let after = self.rewrap.as_ref().and_then(|rewrap| rewrap.after);
        if keys.last().is_none_or(|last| Some(last.blob) <= after) {
            if let Some(Rewrap { wrong, .. }) = self.rewrap.take() {
                (self.meta.check_keys, self.meta.rewrap) = (false, false);
                self.files_missing(&wrong);
                self.ask_for(at.now, &wrong);
            }
            return;
        }
        let blobs = keys.iter().map(|key| key.blob).collect();
        let scopes: BTreeMap<Id, Scope> = self
            .files_named(&blobs)
            .into_iter()
            .filter_map(
                |named| {
                    if let Body::File(file) = named.body { Some((file.blob, named.scope)) } else { None }
                },
            )
            .collect();
        // Another device may have begun an epoch and be quicker with it than its link: then this one begins again when
        // it has read the links. If there is none, nobody can open the file.
        let head = self.chain.as_ref().map(|chain| chain.head().0);
        let ahead = |scope: Scope, key: &FileKey| {
            self.chain.as_ref().is_some_and(|chain| key.epoch >= chain.next_epoch(scope))
        };
        let ahead: BTreeSet<Id> = keys
            .iter()
            .filter(|known| scopes.get(&known.blob).is_some_and(|scope| ahead(*scope, &known.key)))
            .map(|known| known.blob)
            .collect();
        if !ahead.is_empty() && self.keys_ahead != head {
            (self.keys_ahead, self.rewrap, self.behind) = (head, None, true);
            return;
        }
        let (mut put, mut last, mut wrong) = (Vec::new(), [0; 16], Vec::new());
        for BlobKey { blob, key } in keys {
            // The server decides how many there are. The rest comes with the next answer.
            if at.random.left.len() < SPARE_RANDOM {
                break;
            }
            last = blob;
            let Some(scope) = scopes.get(&blob) else { continue };
            if ahead.contains(&blob) {
                wrong.push(blob);
                continue;
            }
            match self.wrapped_anew(at, *scope, blob, key) {
                Ok(key) => put.extend(key.filter(|_| self.meta.rewrap).map(|key| BlobKey { blob, key })),
                Err(Malformed) => wrong.push(blob),
            }
        }
        let after = put.is_empty().then_some(last);
        if let Some(rewrap) = &mut self.rewrap {
            (rewrap.put, rewrap.last) = (put, last);
            rewrap.after = after.or(rewrap.after);
            rewrap.wrong.extend(wrong);
        }
    }

    /// `None`: it is of the newest epoch, or this device has not got a secret. An error: nobody can open the file.
    fn wrapped_anew(
        &self,
        at: &mut Moment,
        scope: Scope,
        blob: Id,
        key: FileKey,
    ) -> Result<Option<FileKey>, Malformed> {
        let Some(chain) = &self.chain else { return Ok(None) };
        let Some(secret) = self.secrets.get(&(scope, key.epoch)) else { return Ok(None) };
        let place = Place { account: chain.account, scope, blob };
        let file = place.unwrap(secret, key.epoch, &key.wrapped).map_err(|_| Malformed)?;
        let newest = chain.epoch(scope).filter(|epoch| *epoch > key.epoch);
        let newest = newest.and_then(|epoch| Some((epoch, self.secrets.get(&(scope, epoch))?)));
        Ok(newest.and_then(|(epoch, secret)| {
            let wrapped = place.wrap(secret, epoch, at.random.take(), &file).ok()?;
            Some(FileKey { epoch, wrapped })
        }))
    }

    pub(super) fn keys_put(&mut self, last: Id) {
        if let Some(rewrap) = &mut self.rewrap {
            (rewrap.after, rewrap.put) = (Some(last), Vec::new());
        }
    }
}

fn is_done(pass: &Pass, size: u64) -> bool {
    u64::from(pass.index) >= parts(size)
}
