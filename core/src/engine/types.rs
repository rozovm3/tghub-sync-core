//! What goes into the engine and what comes out. Every type has one encoding, the one of [`crate::cbor`]: a structure is
//! an array of its fields in order, a variant is `[number, value]`, a list is an array, nothing (`()`) is an empty
//! array, `None` is null, numbers and `bool` (0, 1) are unsigned integers, ids and bytes are byte strings.

use alloc::string::String;
use alloc::vec::Vec;

use crate::api::{Denied, Head, Limit, Usage};
use crate::cbor::{Malformed, Reader, Writer};
use crate::chain::{Hash, Id, Session, read_session, write_session};
use crate::codec::{Codec, code, message, structure, variants};
use crate::keys::Scope;
use crate::merge::SeenIn;
use crate::record::{Body, File, Held, MsgKey, Report, SettingKey, Target, Value};

/// How many fresh random bytes every call needs.
pub const RANDOM: usize = 8 * 1024;

/// Why a command was not carried out. Except after [`Error::Broken`], nothing has changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// Not a command, or a value in it is not allowed.
    Invalid,
    /// Fewer than [`RANDOM`] bytes, or the same ones as last time.
    Random,
    /// The record is longer than an envelope may carry.
    TooLong,
    /// Not now: the engine has not been started, has been started already, or has stopped.
    State,
    /// The device is not a member of the scope.
    Scope,
    /// Fewer than 24 hours since this device was connected: it may neither connect nor disconnect others yet.
    TooYoung,
    /// Too many codes have failed: wait, see [`Command::Invite`] and [`Command::Join`].
    TooManyAttempts,
    /// Not in use: [`Command::Revoke`] never fails because of the moment, see [`Warning::StillCounts`].
    NotKnown,
    /// What was saved cannot be read.
    Damaged,
    /// The engine can no longer be used: drop it and make another from what is saved.
    Broken,
}

impl From<Malformed> for Error {
    fn from(_: Malformed) -> Self {
        Error::Invalid
    }
}

impl Codec for Session {
    fn write(&self, w: &mut Writer) {
        write_session(w, self);
    }
    fn read(r: &mut Reader) -> Result<Self, Malformed> {
        read_session(r)
    }
}

message! { Command Output }

variants! {
    Command {
        /// Time has passed: see [`Output::wake`].
        Tick(()) = 0,
        Answer(Answered) = 1,
        /// `true`: the application is in use, so forget the pauses after failures and keep a call open for news.
        /// `false` (at the beginning): read what is new once, send what waits, then rest.
        Listen(bool) = 2,
        /// Tries again after [`Event::Stopped`]. If the reason is still there, the engine stops again.
        /// [`Command::Revoke`] and [`Command::Leave`] do the same by themselves, and their link goes out first.
        Resume(()) = 3,

        /// Begins a new space with this as its first device.
        Create(Create) = 10,
        /// Connects this device by the code another one shows. Refused with [`Error::TooManyAttempts`] for ten
        /// minutes after three failures in ten minutes.
        Join(Join) = 11,

        /// Something the client has saved, to be brought to the other devices. What they have already is not sent
        /// again, so a client may pass everything it has. Never pass on what came as an [`Event`], except what the user
        /// brings back after [`Event::Gone`]; then also the [`Body::File`] that had come with it.
        Record(Merged) = 20,
        /// A setting changed on this device.
        Set(Setting) = 21,
        /// What this device holds, for the daily report. Pass it now and then.
        Held(Vec<Held>) = 22,
        /// Everything merged so far, in pages, as if it had just come: `None`, then what [`Event::Shown`] says.
        Show(Option<Vec<u8>>) = 23,

        /// Shows a code to connect another device. After three failures in an hour it is refused with
        /// [`Error::TooManyAttempts`] for an hour, unless `true`: the user has been warned and insists.
        Invite(bool) = 30,
        /// The user's answer to [`Event::Asks`].
        Approve(bool) = 31,
        /// The user has closed the screen with the code, on either side.
        StopPairing(()) = 32,
        Revoke(Revoke) = 33,
        /// Disconnects this device itself, once what waits has been sent, or after an hour in which the server took
        /// nothing: see [`Warning::Unsent`]. After [`Event::Stopped`] with [`Stop::Left`] delete all that was saved.
        Leave(()) = 34,

        /// Sends the file of a message to the server. Nothing happens if it is there or was evicted, see
        /// [`Upload::again`].
        Upload(Upload) = 40,
        Download(Download) = 41,
        /// Drops the upload and the download of this message.
        Cancel(Target) = 42,
        /// Whether files may be uploaded now, by the user's settings, network and power. `false` at the beginning.
        Uploads(bool) = 43,
        /// Has the server delete, in a week, all files no record speaks of. [`Error::Scope`]: this device does not see
        /// all records. If it turns out later that it does not, nothing is deleted.
        Cleanup(()) = 44,
        /// Encrypts the keys of all files anew after a removal.
        Rewrap(()) = 45,
        /// Answer: [`Event::Usage`].
        Usage(()) = 46,
    }
}

structure! {
    Answered {
        /// [`Task::id`]. An unknown one is ignored.
        task: u64,
        /// What [`Action`] says. `None`: it failed.
        result: Option<Vec<u8>>,
    }
}

structure! {
    Create {
        /// The token of the invitation; `None` for a further account of the same person. Another one replaces an
        /// invitation the server has refused.
        invite: Option<[u8; 16]>,
        /// The person's key, from [`Event::Member`] of another account; `None`: make one.
        member: Option<[u8; 32]>,
        /// The Telegram session of this device.
        session: Session,
    }
}

structure! {
    Join { code: String, session: Session, }
}

structure! {
    Merged { scope: Scope, body: Body, }
}

structure! {
    Setting { key: SettingKey, value: Value, }
}

structure! {
    Revoke {
        device: Id,
        /// Its Telegram session has ended. Only then may a young device do it.
        ended: bool,
        /// It has not been trusted since this moment (milliseconds), because it was stolen then, for example: what it
        /// has written later is taken back, on all devices. Also for a device that has left already.
        since: Option<u64>,
    }
}

structure! {
    Upload {
        scope: Scope,
        target: Target,
        size: u64,
        /// SHA-256 of the file. The file must not change until the upload is over.
        content: Hash,
        /// The user asks for it, or it is an answer to [`Event::Missing`]: upload it even if records say that it is
        /// there or was evicted. What is there stays until then, unless it is larger.
        again: bool,
    }
}

structure! {
    /// `file` as it came in a record.
    Download { scope: Scope, file: File, }
}

structure! {
    #[derive(Default)]
    Output {
        events: Vec<Event>,
        changes: Vec<Change>,
        tasks: Vec<Task>,
        /// Call again at this time (milliseconds) at the latest, if the application is running then.
        wake: Option<u64>,
        /// Records that wait to be sent. While there are thousands, do not pass more.
        queued: u32,
    }
}

// ---------------------------------------------------------------- to be saved

structure! {
    /// One row of a table from keys to values.
    Change {
        key: Vec<u8>,
        /// `None`: delete the row.
        value: Option<Vec<u8>>,
        class: Class,
    }
}

code! {
    Class {
        /// As private as the saved messages themselves.
        Plain = 0,
        /// A key. It belongs into the keychain, or whatever the system has for keys.
        Secret = 1,
        /// Not needed to start the engine: it asks for it with [`Action::Load`].
        Lazy = 2,
    }
}

// ---------------------------------------------------------------- to be done

structure! {
    /// At most three at once, and they do not depend on each other.
    Task {
        id: u64,
        /// This earlier task is no longer needed. Its call may be cancelled; its answer is ignored.
        replaces: Option<u64>,
        action: Action,
    }
}

variants! {
    Action {
        /// Result: the body of the answer, whatever the HTTP status.
        Send(Send) = 0,
        /// Result: an array with the saved value, or null, for each of these keys.
        Load(Vec<Vec<u8>>) = 1,
        /// Result: this piece of a file, of one to be uploaded or of what has come so far of a download.
        Read(ReadPart) = 2,
    }
}

structure! {
    /// `POST` to [`crate::api::PATH`].
    Send {
        body: Vec<u8>,
        /// Seconds after which the call has failed.
        timeout: u32,
    }
}

structure! {
    ReadPart {
        /// The message whose file is being uploaded; `None`: the file being downloaded.
        upload: Option<Target>,
        blob: Id,
        offset: u64,
        length: u32,
    }
}

// ---------------------------------------------------------------- to be told

variants! {
    Event {
        /// The joined state of something after records have come: put it in place of what the client has. Copies,
        /// versions and "seen" marks as they are now; the file of a message, or that it is no longer on the server
        /// ([`Body::Evict`]); and what is erased for good: delete it now.
        Merged(Merged) = 0,
        /// Another device has erased this. Do not show it any more, but do not delete it either: that has time until it
        /// comes as [`Event::Merged`], a week later, or until [`Event::Returned`].
        Erased(Merged) = 6,
        /// This erasure does not count any more: it came from a device that is not trusted. Show it all again, and pass
        /// with [`Command::Record`] once more what of it this device has saved itself.
        Returned(Merged) = 7,
        /// The value of a setting for all devices.
        Setting(Setting) = 1,
        /// Not to be shown: this copy came about only because I cleared the chat myself.
        Hidden(MsgKey) = 2,
        Reported(Reported) = 3,
        /// This does not count any more: it came from a device that is no longer trusted. See [`Revoke::since`]. It is told
        /// once and has no term. Do not show it, but keep a message, a version or a file until the user has decided: to
        /// bring it back, pass it with [`Command::Record`] and [`Command::Upload`].
        Gone(Gone) = 5,
        /// The end of a page of [`Command::Show`]: pass this for the next one. `None`: that was all.
        Shown(Option<Vec<u8>>) = 4,

        /// All that was on the server has been read.
        Synced(()) = 10,
        /// Who is connected, or is to be disconnected, has changed. Also with the first output after a start.
        Devices(Devices) = 11,
        /// Compare with Telegram's list of sessions: warn if it says that the session has ended and it has not.
        Removed(Removed) = 12,
        /// What this device had written last does not count any more. Its [`Event::Removed`] came before.
        Distrusted(Distrusted) = 15,
        /// Something has happened to the recovery key. This version does not set one, so ask the user whether it was them.
        Recovery(Recovery) = 16,
        /// Secret. For [`Create::member`] of further accounts.
        Member([u8; 32]) = 13,
        /// In how many days what is deleted has gone from the server's backups too. `None`: not known.
        DeletedAfter(Option<u32>) = 14,

        Code(ShownCode) = 20,
        /// A device with this session knows the code. Ask the user, then [`Command::Approve`].
        Asks(Session) = 21,
        Paired(()) = 22,
        PairingFailed(PairingFailure) = 23,

        /// The other devices can have the file.
        Uploaded(File) = 30,
        /// To be written at `offset`. If that fails, [`Command::Cancel`].
        Part(Part) = 31,
        /// The file is complete and is the right one.
        Downloaded(File) = 32,
        FileFailed(FileFailed) = 33,
        /// The server has lost this file. If it is here, upload it again ([`Upload::again`]).
        Missing(Merged) = 34,
        Usage(Usage) = 35,

        Warning(Warning) = 40,
        /// Nothing is sent or read any more; local records are still taken. Also with the first output after a start, as
        /// long as it lasts.
        Stopped(Stop) = 41,
    }
}

structure! {
    Reported { device: Id, report: Report, }
}

structure! {
    /// `by`: the devices of which some records do not count any more. It came from one of them; from which one, if there
    /// are more, is not known.
    Gone { scope: Scope, what: Lost, by: Vec<Id>, }
}

variants! {
    Lost {
        /// A copy or a version. One that this device has saved itself is to be kept, and passed with
        /// [`Command::Record`] once more: when the other one was quicker, this device had nothing to add.
        Message(Target) = 0,
        /// The file of a message that is still there.
        File(Target) = 1,
        Seen(SeenIn) = 2,
        /// Nobody else has set it.
        Setting(SettingKey) = 3,
    }
}

structure! {
    /// `by`: as in [`Removed`].
    Recovery { change: RecoveryChange, by: Vec<Id>, }
}

code! {
    RecoveryChange {
        /// There was none before.
        Set = 0,
        Replaced = 1,
        /// By itself.
        Dropped = 2,
        /// It came from a device that is not trusted, and does not count any more.
        Void = 3,
    }
}

structure! {
    /// `by`: as in [`Removed`].
    Distrusted { device: Id, by: Vec<Id>, }
}

structure! {
    Devices {
        /// Of the chain, for comparing two devices by eye.
        head: Head,
        /// Also those that have left.
        devices: Vec<Device>,
    }
}

structure! {
    Device {
        id: Id,
        session: Session,
        /// Milliseconds.
        joined: u64,
        connected: bool,
        /// The device this engine runs on.
        this: bool,
        /// Here it was decided to disconnect it or to take back what it has written, and that is not done yet.
        pending: bool,
    }
}

structure! {
    /// `by`: who signed; empty: the recovery key.
    Removed { device: Id, by: Vec<Id>, ended: bool, }
}

structure! {
    /// `until`: milliseconds.
    ShownCode { code: String, until: u64, }
}

code! {
    PairingFailure {
        /// A wrong code, or the server has interfered.
        Code = 0,
        /// Nobody has answered in time, or the server is out of reach.
        Timeout = 1,
        /// The user has refused or closed the screen, here or there.
        Refused = 2,
        /// The third failure in a row: if the digits were right, the server may be interfering.
        Suspicious = 3,
        /// The space has no room for another device.
        Full = 4,
    }
}

structure! {
    Part { blob: Id, offset: u64, data: Vec<u8>, }
}

structure! {
    FileFailed { target: Target, reason: FileFailure, }
}

code! {
    FileFailure {
        /// Not on the server.
        Gone = 0,
        /// The bytes are not those of the file, on the server or here.
        Wrong = 1,
        /// The file to be uploaded cannot be read.
        Unreadable = 2,
    }
}

variants! {
    Warning {
        /// The server does not prove the key of the invitation, or speaks another version.
        Server(()) = 0,
        /// The server was restored from a backup of this moment (milliseconds): the user should look at the devices
        /// and at recent deletions.
        Restored(Option<u64>) = 1,
        /// The server has this address now. Go there; the engine checks that it is the same one.
        Moved(String) = 2,
        NoRoom(Limit) = 3,
        Denied(Denied) = 4,
        InviteGone(()) = 5,
        /// The server keeps back records of this device.
        Withheld(Id) = 6,
        /// Nothing has been heard of this device for 14 days: it is switched off, or the server hides it.
        Silent(Id) = 7,
        /// A record of this device was not understood: a newer version, most likely.
        NotUnderstood(Id) = 8,
        /// The device could not be disconnected, or not yet: the server says again and again that it has written more
        /// than it shows.
        NotRemoved(Id) = 9,
        /// The server has no genuine snapshot of the scope, though it has deleted older records. A device that has
        /// merged what does not count any more goes on with what it has, and tries again every day.
        NoSnapshot(Scope) = 10,
        /// Something is dated in the future: a clock is wrong.
        Clock(()) = 11,
        /// Somebody has passed on an earlier secret wrongly: what this device wrote then cannot be read.
        Unreadable(Id) = 12,
        /// What this device has written since [`Revoke::since`] still counts; it is disconnected all the same. The theft
        /// was noticed too late: no device still trusted knows here how far its log went by then, or the server has only
        /// snapshots with all of it. Or the server has not taken the link that says otherwise; then the engine goes on
        /// trying.
        StillCounts(Id) = 13,
        /// Two devices do not agree on what a log contains. One report is no proof against anybody: either the server
        /// shows them different things, or the reporter is broken or not to be trusted.
        Contradicts(Contradiction) = 14,
        /// A new secret was not passed on to this device: it cannot read or send anything written with it. Who has
        /// done that (empty: the recovery key, or not known). Disconnecting that device, or anything else that begins
        /// another epoch, helps; or connect this one anew.
        LeftOut(Vec<Id>) = 15,
        /// This device has left with so many records unsent: the server took none for an hour. The others never get
        /// them. Comes before [`Event::Stopped`].
        Unsent(u32) = 16,
        /// Not everything that was saved is here, the keys or the rest of it: this device has to be connected anew. The
        /// engine deletes what is left. In the list of devices it may stay as one more, to be disconnected.
        NotConnected(()) = 17,
        /// These devices are disconnected as well: the one that is not trusted has connected them since then, or one of
        /// them has. If one of them is honest, connect it again.
        AlsoRemoved(Vec<Id>) = 18,
        /// The device is disconnected, and nothing has been taken back: as far as is known it had written nothing after
        /// [`Revoke::since`]. If something is wrong all the same, name an earlier moment.
        NothingSince(Id) = 19,
    }
}

structure! {
    /// `by` reports of the log of the device `log` what this device has read otherwise.
    Contradiction { log: Id, by: Id, }
}

variants! {
    /// Why the engine has stopped. It is saved, and lasts until [`Command::Resume`]. No single device can bring it about,
    /// except by disconnecting this one.
    Stop {
        /// [`Command::Leave`] is done.
        Left(()) = 0,
        /// Another device has disconnected this one.
        Removed(()) = 1,
        /// There are two chains of devices.
        Fork(Fork) = 2,
        /// This device has signed two different logs, or the server has made it look so.
        LogFork(Id) = 3,
        /// The server shows an older state without saying that it was restored.
        Rollback(()) = 4,
        /// The server has lost records of this device that it no longer has: connect it anew.
        LogLost(()) = 5,
        /// A link or an envelope is invalid, though every server checks them.
        Damaged(()) = 7,
    }
}

structure! {
    /// Who signed the link this device knows and the other one. Empty: not known.
    Fork { seq: u64, known: Vec<Id>, other: Vec<Id>, }
}
