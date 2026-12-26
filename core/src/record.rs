//! Records: what an envelope carries once opened (specification, 4.4 and 6.3). One canonical form that every client
//! translates to and from what it stores itself.
//!
//! Times are in seconds, by Telegram's clock. Text offsets are in UTF-16 units, as everywhere in Telegram. A value has
//! exactly one encoding; an unknown kind, key or value makes the whole record [`Error::Unknown`].

use alloc::string::String;
use alloc::vec::Vec;

use crate::blob::MAX_SIZE;
use crate::cbor::{Malformed, Reader, Writer};
use crate::codec::{Codec, code, structure, variants};
use crate::crypto::{hkdf_sha256, sha256};

const VERSION: u64 = 1;
/// What records this version of the core understands; it grows with every new kind or value, and
/// [`Body::understood_since`] must know of them. Before writing something new, look whether every device's [`Report`]
/// says it is understood there.
pub const UNDERSTANDS: u32 = 2;
/// Longest record that removes something and is still accepted when the space on the server is used up. Split longer
/// lists.
pub const MAX_REMOVAL: usize = 3 * 1024;
/// Longest [`Media::preview`] and [`Media::waveform`].
const MAX_PREVIEW: usize = 2048;
/// Telegram's service chat, where login codes arrive: never saved, never synchronised.
const SERVICE_CHAT: u64 = 777_000;
/// How far ahead of Telegram's time a message may be dated, and whatever erases or hides one. Later ones wait.
pub(crate) const NEAR: u64 = 5 * 60;
/// The same for times that erase and hide nothing.
pub(crate) const AHEAD: u64 = 24 * 60 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not a record, or one that no version accepts. Every device passes over it.
    Malformed,
    /// Well-formed, but not of a kind this version knows. Keep it: [`crate::merge::State::keep`].
    Unknown,
}

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Self {
        Self::Malformed
    }
}

code! {
    /// Secret chats have no kind here: their ids mean nothing on another device.
    PeerKind { User = 0, Group = 1, Channel = 2, }
}

structure! {
    /// A user, basic group or channel by its bare id, without the packing any client uses.
    #[derive(Copy)]
    Peer { kind: PeerKind, id: u64, }
}

structure! {
    /// A message of a chat by the date Telegram gave it, not that of an edit, and its server id. Ordered as in the chat.
    #[derive(Copy)]
    MsgId { date: u32, id: u32, }
}

structure! {
    /// A message. Its date is part of its name, so a record can only speak of messages that were there by a given
    /// moment: see [`crate::merge::State::follow`].
    #[derive(Copy)]
    MsgKey { peer: Peer, date: u32, id: u32, }
}

impl MsgKey {
    pub fn new(peer: Peer, MsgId { date, id }: MsgId) -> Self {
        Self { peer, date, id }
    }

    pub fn within(&self) -> MsgId {
        MsgId { date: self.date, id: self.id }
    }
}

structure! {
    /// A replaced version: its own date (of the message or of the edit that made it) and a hash of its text. Formatting
    /// is left out, because clients do not keep all of it alike.
    #[derive(Copy)]
    VersionKey { message: MsgKey, date: u32, text: [u8; 16], }
}

impl VersionKey {
    /// Before this moment there was no such version.
    pub(crate) fn since(&self) -> u32 {
        self.date.max(self.message.date)
    }
}

code! {
    EntityKind {
        Mention = 1, Hashtag = 2, BotCommand = 3, Url = 4, Email = 5, Bold = 6, Italic = 7, Code = 8,
        /// `text`: the language.
        Pre = 9,
        /// `text`: the address.
        TextUrl = 10,
        /// `id`: the user.
        MentionName = 11,
        Phone = 12, Strike = 13,
        /// `id`: 1 if collapsed.
        Blockquote = 14,
        Underline = 15, BankCard = 16, Spoiler = 17,
        /// `id`: the document.
        CustomEmoji = 18,
        /// `id`: the date, `text`: Telegram's format flags as a number.
        FormattedDate = 19,
        TonAddress = 20, Cashtag = 21,
    }
}

structure! {
    /// The derived order of the fields is the order entities must have in a text.
    Entity { offset: u32, length: u32, kind: EntityKind, id: Option<u64>, text: Option<String>, }
}

structure! {
    /// Text with formatting. Make it with [`Text::new`].
    Text { text: String, entities: Vec<Entity>, }
}

impl Text {
    /// Drops entities that do not fit the text and puts the rest in order.
    pub fn new(text: String, mut entities: Vec<Entity>) -> Self {
        let length = text.encode_utf16().count();
        entities.retain(|entity| entity.fits(length));
        entities.sort();
        entities.dedup();
        Self { text, entities }
    }

    fn valid(&self) -> bool {
        let length = self.text.encode_utf16().count();
        self.entities.iter().all(|entity| entity.fits(length)) && self.entities.is_sorted_by(|a, b| a < b)
    }
}

impl Entity {
    fn fits(&self, length: usize) -> bool {
        self.length > 0 && u64::from(self.offset) + u64::from(self.length) <= length as u64
    }
}

structure! {
    Reply { peer: Option<Peer>, id: Option<u32>, quote: Option<Text>, }
}

structure! {
    Forward {
        from: Option<Peer>,
        /// The name of a sender who hides the account.
        name: Option<String>,
        date: u32,
        id: Option<u32>,
        author: Option<String>,
    }
}

variants! {
    ReactionKind { Emoji(String) = 0, Custom(u64) = 1, Star(bool) = 2, }
}

structure! {
    Reaction { kind: ReactionKind, count: u32, }
}

code! {
    MediaKind {
        Photo = 0, Video = 1, Round = 2, File = 3, Voice = 4, Music = 5, Gif = 6, Sticker = 7,
    }
}

structure! {
    /// What is known of a file without the file. Its bytes travel separately, see [`File`]: ids and references of
    /// Telegram expire or are lost in local copies.
    Media {
        kind: MediaKind,
        size: u64,
        name: Option<String>,
        mime: Option<String>,
        width: Option<u32>,
        height: Option<u32>,
        duration_ms: Option<u64>,
        title: Option<String>,
        performer: Option<String>,
        spoiler: bool,
        /// The tiny picture that comes inside Telegram's messages, as it came (`photoStrippedSize`).
        preview: Option<Vec<u8>>,
        /// Of a voice message, as it came.
        waveform: Option<Vec<u8>>,
    }
}

impl Media {
    fn valid(&self) -> bool {
        [&self.preview, &self.waveform].into_iter().flatten().all(|bytes| bytes.len() <= MAX_PREVIEW)
    }
}

structure! {
    /// The message as it was. Of two snapshots of one message the fuller is kept, whole.
    Content {
        from: Option<Peer>,
        edited: Option<u32>,
        topic: Option<u32>,
        group: Option<u64>,
        author: Option<String>,
        via_bot: Option<u64>,
        text: Text,
        /// A poll, place, contact and the like in words.
        described: Option<String>,
        media: Option<Media>,
        reply: Option<Reply>,
        forward: Option<Forward>,
        views: Option<u32>,
        reactions: Vec<Reaction>,
    }
}

impl Content {
    /// A total order in which the fuller snapshot is greater, so that every device keeps the same one.
    pub(crate) fn fullness(&self) -> (u32, usize, usize, Vec<u8>) {
        let present = [
            self.from.is_some(),
            self.topic.is_some(),
            self.group.is_some(),
            self.author.is_some(),
            self.via_bot.is_some(),
            !self.text.text.is_empty(),
            !self.text.entities.is_empty(),
            self.described.is_some(),
            self.media.is_some(),
            self.reply.is_some(),
            self.forward.is_some(),
            self.views.is_some(),
            !self.reactions.is_empty(),
        ];
        let mut w = Writer::new();
        self.write(&mut w);
        let bytes = w.finish();
        let filled = present.into_iter().filter(|present| *present).count();
        (self.edited.unwrap_or(0), filled, bytes.len(), bytes)
    }
}

/// Facts about a copy. Once any device has seen one, it stays: a poorer snapshot must not lose a protection.
pub mod flags {
    /// Deleted in the chat.
    pub const DELETED: u32 = 1;
    /// Self-destructing media opened, or out of time, but kept.
    pub const BURNED: u32 = 2;
    /// The sender has been told that it was viewed.
    pub const VIEWED: u32 = 4;
    /// Deleted by me with "keep for myself".
    pub const KEPT_BY_ME: u32 = 8;
    /// Protected content.
    pub const NO_FORWARDS: u32 = 16;
    /// The message or its media had a timer or could be viewed once.
    pub const SELF_DESTRUCT: u32 = 32;
    pub const OUTGOING: u32 = 64;
    pub const POST: u32 = 128;
    pub(crate) const ALL: u32 = 255;
}

structure! {
    /// The copy of a message that one device has saved.
    Copy {
        key: MsgKey,
        /// When that device saved it.
        captured: u32,
        flags: u32,
        content: Content,
    }
}

structure! {
    /// A version that an edit has replaced.
    Version {
        message: MsgKey,
        /// The date of this version, not of the edit that replaced it.
        date: u32,
        /// When the device noticed the edit.
        captured: u32,
        text: Text,
        media: Option<Media>,
    }
}

impl Version {
    pub fn key(&self) -> VersionKey {
        let mut text = [0; 16];
        text.copy_from_slice(&sha256(self.text.text.as_bytes())[..16]);
        VersionKey { message: self.message, date: self.date, text }
    }
}

structure! {
    /// Copies erased everywhere, with the versions of the same messages. `ids` lists everything the erasing device
    /// has; `until` adds what others had saved by then and not sent yet, of messages that were there by then.
    EraseMessages { peer: Peer, ids: Vec<MsgId>, until: Option<u32>, }
}

structure! {
    EraseVersions { peer: Peer, keys: Vec<VersionKey>, until: Option<u32>, }
}

structure! {
    /// Media erased everywhere; the messages stay. `until` is when that was: of the messages in `ids` it erases what
    /// had been saved by then, of the listed kinds also what others had saved in this chat by then. Without it all media
    /// of the messages in `ids` is meant, whenever it is saved.
    EraseMedia { peer: Peer, ids: Vec<MsgId>, kinds: Vec<MediaKind>, until: Option<u32>, }
}

structure! {
    /// I cleared or left the chat: other devices must not take the messages that vanished for deleted ones. What was
    /// saved before stays.
    OwnClear {
        peer: Peer,
        /// The last message cleared: neither a later date nor a greater id is meant. If its date is not known, `at`.
        last: MsgId,
        at: u32,
    }
}

structure! {
    /// "Seen up to here" of a chat, or of a topic or the comments under a post by the root message. It only affects
    /// what is shown: receiving it must never send anything to Telegram.
    Seen {
        peer: Peer,
        root: Option<u32>,
        /// This message and those not later than it, by date and then by id.
        last: MsgId,
    }
}

code! {
    /// Settings of saving messages.
    Saving {
        Deleted = 0, DeletedPrivate = 1, DeletedGroups = 2, DeletedChannels = 3,
        Edits = 4, EditsPrivate = 5, EditsGroups = 6, EditsChannels = 7,
        Media = 8, MediaPrivate = 9, MediaPrivateGroups = 10, MediaPublicGroups = 11, MediaPrivateChannels = 12,
        MediaPublicChannels = 13,
        Formatting = 14, Reactions = 15, Bots = 16, Icons = 17, Translucent = 18,
        /// Text; empty: none.
        DeletedMark = 19,
        /// Text; empty: Telegram's own.
        EditedMark = 20,
        /// Days; 0: for ever.
        KeepPrivate = 21, KeepGroups = 22, KeepChannels = 23,
        /// One bit for each kind of media that is **not** saved: 1 photos, 2 videos, 4 voice and round video messages,
        /// 8 GIFs, 16 music, 32 other files. Leave bits you do not know as they are. Of no account where `Media` or the
        /// switch of that kind of chat is off.
        MediaSkipPrivate = 24, MediaSkipPrivateGroups = 25, MediaSkipPublicGroups = 26, MediaSkipPrivateChannels = 27,
        MediaSkipPublicChannels = 28,
    }
}

code! {
    Ghost {
        Read = 0, Stories = 1, Online = 2, Typing = 3, Offline = 4,
        /// 1: reading is reported once I answer.
        ReadAfterAction = 5,
        Scheduled = 6,
        /// 0: never, 1: in Ghost Mode, 2: always.
        Silent = 7,
        SuggestStories = 8,
        LockRead = 9, LockStories = 10, LockOnline = 11, LockTyping = 12, LockOffline = 13,
    }
}

code! {
    /// Values of all: 0 as everywhere, 1 never, 2 always.
    Exception { Save = 0, Read = 1, Typing = 2, }
}

structure! {
    ChatException { peer: Peer, item: Exception, }
}

code! {
    /// How long the server keeps what is saved, in days from the saving; 0: for ever. Devices keep theirs by
    /// [`Saving::KeepPrivate`] and the like.
    Server {
        KeepCopies = 0,
        /// Not longer than the copies.
        KeepMedia = 1,
    }
}

variants! {
    SettingKey { Saving(Saving) = 0, Ghost(Ghost) = 1, Exception(ChatException) = 2, Server(Server) = 3, }
}

variants! {
    Value { Number(u32) = 0, Text(String) = 1, }
}

impl SettingKey {
    fn allows(&self, value: &Value) -> bool {
        match (self, value) {
            (Self::Saving(Saving::DeletedMark | Saving::EditedMark), Value::Text(text)) => text.len() <= 64,
            (_, Value::Text(_)) => false,
            (Self::Saving(Saving::DeletedMark | Saving::EditedMark), _) => false,
            (Self::Saving(Saving::KeepPrivate | Saving::KeepGroups | Saving::KeepChannels), _) => true,
            (
                Self::Saving(
                    Saving::MediaSkipPrivate
                    | Saving::MediaSkipPrivateGroups
                    | Saving::MediaSkipPublicGroups
                    | Saving::MediaSkipPrivateChannels
                    | Saving::MediaSkipPublicChannels,
                ),
                _,
            ) => true,
            (Self::Server(_), _) => true,
            (Self::Exception(_) | Self::Ghost(Ghost::Silent), Value::Number(number)) => *number <= 2,
            (_, Value::Number(number)) => *number <= 1,
        }
    }

    /// How private a value is, for keys where of two changes made without knowledge of each other the more private one
    /// must win. `None`: the later one wins.
    pub(crate) fn privacy(&self, value: &Value) -> Option<u32> {
        let Value::Number(number) = value else { return None };
        match self {
            Self::Ghost(Ghost::ReadAfterAction) => Some(1 - (*number).min(1)),
            Self::Ghost(
                Ghost::Read
                | Ghost::Stories
                | Ghost::Online
                | Ghost::Typing
                | Ghost::Offline
                | Ghost::Scheduled
                | Ghost::SuggestStories,
            ) => Some(*number),
            Self::Exception(ChatException { item: Exception::Read | Exception::Typing, .. }) => {
                Some(match number {
                    1 => 2,
                    0 => 1,
                    _ => 0,
                })
            }
            _ => None,
        }
    }
}

structure! {
    /// A moment of a device's hybrid clock: orders changes of settings.
    #[derive(Copy, Default)]
    Stamp { ms: u64, counter: u32, }
}

structure! {
    /// The latest change of a setting by `device` that the author of another change had seen.
    #[derive(Copy)]
    SeenChange { device: [u8; 16], stamp: Stamp, }
}

structure! {
    /// A setting changed on the authoring device.
    Change {
        key: SettingKey,
        value: Value,
        stamp: Stamp,
        /// The changes of this setting it replaces, by device.
        seen: Vec<SeenChange>,
    }
}

variants! {
    /// Whose media a file is: of the copy of a message or of one of its replaced versions.
    Target { Copy(MsgKey) = 0, Version(VersionKey) = 1, }
}

impl Target {
    pub fn message(&self) -> &MsgKey {
        match self {
            Self::Copy(key) => key,
            Self::Version(key) => &key.message,
        }
    }

    pub(crate) fn since(&self) -> u32 {
        match self {
            Self::Copy(key) => key.date,
            Self::Version(key) => key.since(),
        }
    }
}

structure! {
    /// The file of a message's media is on the server. Its key is not here but beside the file ([`crate::media`]), so
    /// that a device gets only the keys of the files it opens.
    File {
        target: Target,
        /// Several messages with the same file may name the same one.
        blob: [u8; 16],
        /// In bytes, [`MAX_SIZE`] at most. The encrypted file may have more behind it, to be cut off.
        size: u64,
        /// SHA-256 of the file: finds one that is there already, and proves that what was fetched is it.
        content: [u8; 32],
    }
}

structure! {
    /// Files removed from the server only: devices keep what they have, but do not upload it again by themselves. An
    /// upload that is asked for gets a new id.
    Evict { blobs: Vec<[u8; 16]>, }
}

structure! {
    /// What the server has of these files cannot be opened: whoever has one is to upload it again. They still count as
    /// stored. Nobody else may have them, and a removal can bring back what was there before.
    Broken { blobs: Vec<[u8; 16]>, }
}

structure! {
    /// How far a device has read a log.
    #[derive(Copy)]
    Reached { device: [u8; 16], seq: u64, hash: [u8; 32], }
}

structure! {
    /// What a device holds itself; no kind of media: text.
    #[derive(Copy)]
    Held { kind: Option<MediaKind>, count: u32, bytes: u64, }
}

structure! {
    /// Written by every device in use once a day. Only the last one of each device matters.
    ///
    /// It shows the others that the device is there and what it has read, so the server cannot keep records or links
    /// from one of them unnoticed.
    Report {
        /// By Telegram's clock. The first field: the later report is the greater.
        at: u32,
        /// [`UNDERSTANDS`] of that device.
        understands: u32,
        /// All logs but those of removed devices.
        reached: Vec<Reached>,
        held: Vec<Held>,
    }
}

structure! {
    /// The author has written a snapshot of the scope this record is in: see [`crate::snapshot`].
    Announcement {
        blob: [u8; 16],
        /// Of the whole file: [`crate::blob::Digest`].
        digest: [u8; 32],
    }
}

variants! {
    Body {
        Copy(Copy) = 0,
        Version(Version) = 1,
        EraseMessages(EraseMessages) = 2,
        EraseVersions(EraseVersions) = 3,
        EraseMedia(EraseMedia) = 4,
        OwnClear(OwnClear) = 5,
        Seen(Seen) = 6,
        Change(Change) = 7,
        Snapshot(Announcement) = 8,
        File(File) = 9,
        Evict(Evict) = 10,
        Report(Report) = 11,
        Broken(Broken) = 12,
    }
}

impl Body {
    fn peer(&self) -> Option<&Peer> {
        Some(match self {
            Self::Copy(copy) => &copy.key.peer,
            Self::Version(version) => &version.message.peer,
            Self::EraseMessages(erase) => &erase.peer,
            Self::EraseVersions(erase) => &erase.peer,
            Self::EraseMedia(erase) => &erase.peer,
            Self::OwnClear(clear) => &clear.peer,
            Self::Seen(seen) => &seen.peer,
            Self::Change(Change { key: SettingKey::Exception(exception), .. }) => &exception.peer,
            Self::File(file) => &file.target.message().peer,
            Self::Change(_) | Self::Snapshot(_) | Self::Evict(_) | Self::Broken(_) | Self::Report(_) => {
                return None;
            }
        })
    }

    /// The latest moments the record names, in seconds; 0 if none. First those that Telegram gave or that erase, hide
    /// or replace something: they must be exact. Then the times of a device's clock that do nothing of the kind.
    fn moments(&self) -> (u64, u64) {
        let last = |ids: &[MsgId], until: &Option<u32>| {
            ids.iter().map(|message| message.date).chain(*until).max().unwrap_or(0)
        };
        let (exact, loose) = match self {
            Self::Copy(Copy { key, captured, content, .. }) => {
                (key.date.max(content.edited.unwrap_or(0)), *captured)
            }
            Self::Version(version) => (version.date.max(version.message.date), version.captured),
            Self::EraseMessages(EraseMessages { ids, until, .. })
            | Self::EraseMedia(EraseMedia { ids, until, .. }) => (last(ids, until), 0),
            Self::EraseVersions(EraseVersions { keys, until, .. }) => {
                (keys.iter().map(VersionKey::since).chain(*until).max().unwrap_or(0), 0)
            }
            Self::OwnClear(clear) => (clear.at.max(clear.last.date), 0),
            Self::Seen(seen) => (seen.last.date, 0),
            Self::File(file) => (file.target.since(), 0),
            Self::Report(report) => (0, report.at),
            Self::Change(change) => return (change.stamp.ms / 1000, 0),
            Self::Snapshot(_) | Self::Evict(_) | Self::Broken(_) => (0, 0),
        };
        (exact.into(), loose.into())
    }

    /// The latest of all moments the record names.
    pub(crate) fn latest(&self) -> u64 {
        let (exact, loose) = self.moments();
        exact.max(loose)
    }

    /// The earliest moment at which its author can have left with all of this counting.
    pub(crate) fn reach(&self) -> u64 {
        let (exact, loose) = self.moments();
        exact.max(loose.saturating_sub(AHEAD))
    }

    /// What of the record counts if its author left at `last`. Of messages dated later nothing does. Its own times that
    /// erase, hide or replace something hold up to then.
    pub(crate) fn until_left(mut self, last: u64) -> Option<Self> {
        let end = u32::try_from(last).unwrap_or(u32::MAX);
        let cut = |until: &mut Option<u32>| *until = until.map(|until| until.min(end));
        match &mut self {
            Self::EraseMessages(EraseMessages { ids, until, .. })
            | Self::EraseMedia(EraseMedia { ids, until, .. }) => {
                ids.retain(|message| message.date <= end);
                cut(until);
            }
            Self::EraseVersions(EraseVersions { keys, until, .. }) => {
                keys.retain(|key| key.since() <= end);
                cut(until);
            }
            Self::OwnClear(clear) => {
                clear.at = clear.at.min(end);
                clear.last.date = clear.last.date.min(end);
            }
            Self::Change(change) => {
                // Still later than every change it has seen.
                let stamp = |counter| Stamp { ms: last.saturating_mul(1000).saturating_add(999), counter };
                change.stamp = change.stamp.min(stamp(u32::MAX));
                for seen in &mut change.seen {
                    seen.stamp = seen.stamp.min(stamp(u32::MAX - 1));
                }
            }
            _ => {}
        }
        (!self.is_empty() && self.reach() <= last).then_some(self)
    }

    /// The [`UNDERSTANDS`] of the first core that can read it.
    pub(crate) fn understood_since(&self) -> u32 {
        match self {
            Self::Change(Change { key: SettingKey::Saving(saving), .. })
                if *saving >= Saving::MediaSkipPrivate =>
            {
                2
            }
            _ => 1,
        }
    }

    /// Whether it is an erasure that names nothing.
    fn is_empty(&self) -> bool {
        match self {
            Self::EraseMessages(EraseMessages { ids, until, .. }) => ids.is_empty() && until.is_none(),
            Self::EraseMedia(EraseMedia { ids, kinds, until, .. }) => {
                ids.is_empty() && (until.is_none() || kinds.is_empty())
            }
            Self::EraseVersions(EraseVersions { keys, until, .. }) => keys.is_empty() && until.is_none(),
            _ => false,
        }
    }

    /// What of the record can be merged at `now`, and what waits because it cannot exist yet.
    pub(crate) fn split(self, now: u64) -> (Option<Self>, Option<Self>) {
        fn halves<T>(
            items: Vec<T>,
            until: Option<u32>,
            now: u64,
            date: fn(&T) -> u32,
        ) -> [(Vec<T>, Option<u32>); 2] {
            let due = |date: u32| u64::from(date) <= now.saturating_add(NEAR);
            let (present, later) = items.into_iter().partition(|item| due(date(item)));
            [(present, until.filter(|until| due(*until))), (later, until.filter(|until| !due(*until)))]
        }
        if self.reach() <= now {
            return (Some(self), None);
        }
        let [present, later] = match self {
            Self::EraseMessages(EraseMessages { peer, ids, until }) => {
                halves(ids, until, now, |message| message.date)
                    .map(|(ids, until)| Self::EraseMessages(EraseMessages { peer, ids, until }))
            }
            Self::EraseMedia(EraseMedia { peer, ids, kinds, until }) => {
                let half = |ids, kinds, until| Self::EraseMedia(EraseMedia { peer, ids, kinds, until });
                let [(present, time), (later, ahead)] = halves(ids.clone(), until, now, |message| message.date);
                if ahead.is_some() {
                    // What has been saved by now is erased now.
                    let time = u32::try_from(now).unwrap_or(u32::MAX);
                    [half(present, Vec::new(), Some(time)), half(ids, kinds, ahead)]
                } else {
                    [half(present, kinds, time), half(later, Vec::new(), until)]
                }
            }
            Self::EraseVersions(EraseVersions { peer, keys, until }) => {
                halves(keys, until, now, VersionKey::since)
                    .map(|(keys, until)| Self::EraseVersions(EraseVersions { peer, keys, until }))
            }
            whole if whole.due() <= now => return (Some(whole), None),
            whole => return (None, Some(whole)),
        };
        let some = |half: Self| (!half.is_empty()).then_some(half);
        (some(present), some(later))
    }

    /// When the first part of it can be merged.
    pub(crate) fn due(&self) -> u64 {
        let first = match self {
            Self::EraseMessages(EraseMessages { ids, until, .. }) => {
                ids.iter().map(|message| message.date).chain(*until).min()
            }
            Self::EraseMedia(EraseMedia { ids, until, .. }) => {
                ids.iter().map(|message| message.date).min().max(*until)
            }
            Self::EraseVersions(EraseVersions { keys, until, .. }) => {
                keys.iter().map(VersionKey::since).chain(*until).min()
            }
            _ => {
                let (exact, loose) = self.moments();
                return exact.saturating_sub(NEAR).max(loose.saturating_sub(AHEAD));
            }
        };
        u64::from(first.unwrap_or(0)).saturating_sub(NEAR)
    }

    /// What the types alone do not say. A record this refuses is malformed for every version to come: what is allowed
    /// later needs a new kind, key or value.
    pub(crate) fn valid(&self) -> bool {
        let media = |media: &Option<Media>| media.as_ref().is_none_or(Media::valid);
        let sorted = |ids: &[MsgId]| ids.is_sorted_by(|a, b| a < b) && ids.iter().all(|message| message.id > 0);
        let served = self.peer().is_some_and(|peer| peer.kind == PeerKind::User && peer.id == SERVICE_CHAT);
        !served
            && match self {
                Self::Copy(Copy { key, flags, content, .. }) => {
                    let quote = content.reply.as_ref().and_then(|reply| reply.quote.as_ref());
                    key.id > 0
                        && flags & !flags::ALL == 0
                        && content.text.valid()
                        && quote.is_none_or(Text::valid)
                        && media(&content.media)
                }
                Self::Version(version) => version.message.id > 0 && version.text.valid() && media(&version.media),
                Self::EraseMessages(erase) => sorted(&erase.ids),
                Self::EraseVersions(erase) => {
                    erase.keys.is_sorted_by(|a, b| a < b)
                        && erase.keys.iter().all(|key| key.message.peer == erase.peer && key.message.id > 0)
                }
                Self::EraseMedia(erase) => sorted(&erase.ids) && erase.kinds.is_sorted_by(|a, b| a < b),
                Self::OwnClear(clear) => clear.last.id > 0,
                Self::Seen(seen) => seen.last.id > 0 && seen.root != Some(0),
                Self::Snapshot(_) => true,
                Self::File(file) => file.target.message().id > 0 && (1..=MAX_SIZE).contains(&file.size),
                Self::Report(report) => {
                    report.reached.is_sorted_by(|a, b| a.device < b.device)
                        && report.reached.iter().all(|reached| reached.seq > 0)
                        && report.held.is_sorted_by(|a, b| a.kind < b.kind)
                }
                Self::Evict(Evict { blobs }) | Self::Broken(Broken { blobs }) => {
                    !blobs.is_empty() && blobs.is_sorted_by(|a, b| a < b)
                }
                Self::Change(change) => {
                    // Whoever has seen a change dates its own later. So nobody can claim to have seen the future and
                    // cancel changes that are still to come.
                    change.key.allows(&change.value)
                        && change.seen.is_sorted_by(|a, b| a.device < b.device)
                        && change.seen.iter().all(|seen| seen.stamp < change.stamp)
                }
            }
    }
}

/// The tag to upload with a record that erases or evicts; `None` for any other. The server accepts such a record even
/// when the space is used up, and tells a new one from a repetition by the tag, which says nothing about what is
/// removed. `key`: [`crate::keys::Purpose::Tag`] of the epoch the record is written in.
pub fn tag(key: &[u8; 32], body: &Body) -> Option<[u8; 16]> {
    match body {
        Body::EraseMessages(_) | Body::EraseVersions(_) | Body::EraseMedia(_) | Body::Evict(_) => {}
        _ => return None,
    }
    let mut w = Writer::new();
    body.write(&mut w);
    let mut tag = [0; 16];
    hkdf_sha256(&[], key, &sha256(&w.finish()), &mut tag).ok()?;
    Some(tag)
}

/// The plaintext of an envelope with `body`, for the Telegram account `user`.
pub fn encode(user: u64, body: &Body) -> Vec<u8> {
    let mut w = Writer::new();
    w.array(3).uint(VERSION).uint(user);
    body.write(&mut w);
    w.finish()
}

/// Reads what [`encode`] wrote. A record of another account than `user` is malformed.
pub fn decode(user: u64, bytes: &[u8]) -> Result<Body, Error> {
    let mut whole = Reader::new(bytes);
    whole.skip()?;
    whole.finish()?;
    let mut r = Reader::new(bytes);
    let items = r.array()?;
    if r.uint()? != VERSION {
        return Err(Error::Unknown);
    }
    if r.uint()? != user {
        return Err(Error::Malformed);
    }
    let known = (items == 3).then(|| Body::read(&mut r).ok()).flatten();
    match known {
        None => Err(Error::Unknown),
        Some(body) if body.valid() => Ok(body),
        Some(_) => Err(Error::Malformed),
    }
}
