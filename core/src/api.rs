//! What clients and the server say to each other (specification, 6.5). Both link this module, so there is one definition.
//!
//! Every call is an HTTPS `POST` to [`PATH`] with one encoded [`Message`]; the answer is one encoded [`Reply`]. HTTP
//! statuses are for proxies and people: a client reads the body, and takes anything that is not a [`Reply`] for a
//! server out of reach.
//!
//! [`Message::Hello`] is asked and answered in the clear, and the answer is signed. Everything else is encrypted on a
//! [`Channel`] to the key the server names there, because a signature does not stop somebody who sits in the middle
//! with a certificate the device trusts (an antivirus, an employer, a stolen certificate): it passes the login on and
//! has the session. This way it sees sizes and times, as the network does.
//!
//! Every call may be repeated when its answer was lost, unless it says otherwise.
//!
//! The contents are opaque to the server, but links and envelopes are signed: it checks them with this same crate.

use alloc::string::String;
use alloc::vec::Vec;

use crate::cbor::{Malformed, Reader, Writer};
use crate::chain::{Hash, Id};
use crate::codec::{Codec, code, structure, variants};
use crate::crypto::{
    self, ed25519_public, ed25519_sign, ed25519_verify, open_secret, seal_secret, sha256, x25519_public,
    xchacha_open, xchacha_seal,
};
use crate::keys::{PREFIX, Scope, Secret, derive};
use crate::media::WRAPPED;

pub const PATH: &str = "/v1";
pub const CONTENT_TYPE: &str = "application/cbor";
/// Of [`Statement::version`]. Another one: this client is too old for the server, or the server for it.
pub const VERSION: u32 = 1;

/// Longest encoded [`Message`].
pub const MAX_REQUEST: usize = 2 * 1024 * 1024 + 64 * 1024;
/// Most envelopes, and their bytes, in one [`Append`]. An answer to [`Wait`] keeps to the same bytes.
pub const MAX_ENVELOPES: usize = 1000;
pub const MAX_ENVELOPE_BYTES: usize = 2 * 1024 * 1024 - 64 * 1024;
/// Most ids or keys in one call, except [`Keep`].
pub const MAX_IDS: usize = 500;
/// Longest time the server holds a call open, in seconds.
pub const MAX_WAIT: u32 = 50;
/// Of the messages in a [`Slot`]: how many each side may send, and how long they may be.
pub const MAX_SLOT_MESSAGES: u32 = 8;
pub const MAX_SLOT_MESSAGE: usize = 16 * 1024;

const STATEMENT_DOMAIN: &[u8] = b"tghub-sync/v1/server-auth";
const LOGIN_DOMAIN: &[u8] = b"tghub-sync/v1/auth";
const MEMBER_DOMAIN: &[u8] = b"tghub-sync/v1/member";
const CHANNEL_DOMAIN: &[u8] = b"tghub-sync/v1/channel/";

/// Names one side of a pairing slot.
pub type Ticket = [u8; 32];

fn domain(domain: &[u8], write: impl FnOnce(&mut Writer)) -> Vec<u8> {
    let mut w = Writer::new();
    write(&mut w);
    [domain, &w.finish()].concat()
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

message! { Message Reply Call Response Statement }

// ---------------------------------------------------------------- the channel

variants! {
    /// A request on the wire.
    Message {
        /// Fresh random bytes. Answer: [`Reply::Hello`].
        Hello([u8; 32]) = 0,
        Sealed(Sealed) = 1,
    }
}

variants! {
    /// An answer on the wire.
    Reply {
        Hello(Hello) = 0,
        /// For [`Channel::open_reply`].
        Sealed(Sealed) = 1,
        /// The request was not even opened. Nobody has signed this: at most, log in again or try later.
        Failed(Failure) = 2,
    }
}

variants! {
    #[derive(Copy)]
    Key {
        /// The channel's secret, sealed to [`Statement::seal`]: before the login, and with it.
        New([u8; 80]) = 0,
        /// After the login the server knows the channel.
        Known(Id) = 1,
    }
}

structure! {
    Sealed { key: Key, nonce: [u8; 24], body: Vec<u8>, }
}

variants! {
    Response { Done(Answer) = 0, Failed(Failure) = 1, }
}

/// Both directions between one client and the server: a fresh secret sealed to the server's key, and
/// XChaCha20-Poly1305 with a key for each direction. [`Login`] makes the session: from then on the server knows whose
/// channel this is, for as long as it says.
///
/// Who takes down the traffic and later steals the server's key can read it: records and files are encrypted for the
/// devices in any case, and TLS is still outside.
#[derive(Clone)]
pub struct Channel {
    id: Id,
    key: Key,
    ask: Secret,
    answer: Secret,
}

impl Channel {
    fn derive(secret: &[u8; 32], key: Key) -> Self {
        let sub = |name: &str| derive(secret, &[PREFIX, "channel/", name].concat());
        Self { id: *derive(secret, &[PREFIX, "channel/id"].concat()), key, ask: sub("ask"), answer: sub("answer") }
    }

    /// A client's new channel. `server`: [`Statement::seal`]; `secret` and `entropy`: fresh random bytes.
    pub fn new(server: &[u8; 32], secret: &[u8; 32], entropy: &[u8; 32]) -> Result<Self, crypto::Error> {
        Ok(Self::derive(secret, Key::New(seal_secret(server, entropy, secret)?)))
    }

    /// The server's side of a [`Key::New`]. `seed`: of the key that signs [`Hello`].
    pub fn accept(seed: &[u8; 32], key: Key) -> Result<Self, crypto::Error> {
        let Key::New(sealed) = key else { return Err(crypto::Error::Aead) };
        Ok(Self::derive(&*open_secret(&seal_key(seed), &sealed)?, key))
    }

    /// What the server remembers it by.
    pub fn id(&self) -> Id {
        self.id
    }

    /// After [`Answer::Session`]: the secret need not be sent any more.
    pub fn logged_in(&mut self) {
        self.key = Key::Known(self.id);
    }

    /// A request; `nonce`: fresh random bytes, for a repetition too. It is needed again to open the reply.
    pub fn seal(&self, nonce: [u8; 24], call: &Call) -> Result<Vec<u8>, crypto::Error> {
        let body = xchacha_seal(&self.ask, &nonce, &bound(b"ask", &self.id, &[]), &call.encode())?;
        Ok(Message::Sealed(Sealed { key: self.key, nonce, body }).encode())
    }

    /// The server opens a request. It must refuse a nonce it has seen on this channel.
    pub fn open(&self, sealed: &Sealed) -> Result<Vec<u8>, crypto::Error> {
        xchacha_open(&self.ask, &sealed.nonce, &bound(b"ask", &self.id, &[]), &sealed.body)
    }

    /// The server's answer to the request with the nonce `asked`; `nonce`: fresh random bytes.
    pub fn seal_reply(
        &self,
        asked: &[u8; 24],
        nonce: [u8; 24],
        response: &Response,
    ) -> Result<Reply, crypto::Error> {
        let body = xchacha_seal(&self.answer, &nonce, &bound(b"answer", &self.id, asked), &response.encode())?;
        Ok(Reply::Sealed(Sealed { key: Key::Known(self.id), nonce, body }))
    }

    /// The answer to the request with the nonce `asked`. `None`: nothing the server has said to it.
    pub fn open_reply(&self, asked: &[u8; 24], sealed: &Sealed) -> Option<Response> {
        let bound = bound(b"answer", &self.id, asked);
        Response::decode(&xchacha_open(&self.answer, &sealed.nonce, &bound, &sealed.body).ok()?).ok()
    }
}

/// An answer opens only as the answer to its own request.
fn bound(direction: &[u8], id: &Id, asked: &[u8]) -> Vec<u8> {
    [CHANNEL_DOMAIN, direction, id, asked].concat()
}

/// The X25519 secret key of a server.
fn seal_key(seed: &[u8; 32]) -> Secret {
    derive(seed, &[PREFIX, "server/box"].concat())
}

/// For [`Statement::seal`].
pub fn seal_public(seed: &[u8; 32]) -> [u8; 32] {
    x25519_public(&seal_key(seed))
}

// ---------------------------------------------------------------- calls and answers

variants! {
    Call {
        // Without a session.
        /// Answer: [`Answer::Session`]. The channel it comes on becomes the session.
        Login(Login) = 1,
        /// By invitation, or a further account of the same person. Answer: [`Answer::Done`]; then log in.
        NewSpace(NewSpace) = 2,
        /// Takes the other side of a pairing slot by its number. Only the first one gets it. Answer:
        /// [`Answer::Slot`]. Not to be repeated.
        ClaimSlot(u32) = 3,
        /// Answer: [`Answer::Done`].
        SendSlot(SendSlot) = 4,
        /// Answer: [`Answer::Message`].
        ReceiveSlot(ReceiveSlot) = 5,
        /// Drops the slot for both sides. Answer: [`Answer::Done`].
        CloseSlot(Ticket) = 6,

        // In a session. These five are open to a device before [`Call::Confirm`]; the first three also to a recovery key.
        /// Links from this number on. Answer: [`Answer::Links`].
        Links(u64) = 10,
        /// A signed link. Answer: [`Answer::Head`].
        AppendLink(Vec<u8>) = 11,
        /// The ends of all logs, those of removed devices too: a reset with the recovery key names them. Answer:
        /// [`Answer::Ends`].
        Ends(()) = 14,
        /// After [`Statement::generation`] has changed: the head this device has pinned. Answer:
        /// [`Answer::Confirmation`].
        Confirm(Confirm) = 12,
        /// Answer: [`Answer::Usage`].
        Usage(()) = 13,

        /// Answer: [`Answer::Appended`].
        Append(Append) = 20,
        /// Answer: [`Answer::News`].
        Wait(Wait) = 21,
        /// What this device has read and applied, so that old records may go. Answer: [`Answer::Done`].
        ConfirmRead(Vec<Position>) = 22,
        /// Registers an uploaded snapshot, after its announcement is in the log. Answer: [`Answer::Done`].
        PutSnapshot(PutSnapshot) = 23,
        /// Newest first, at most two of each scope. Answer: [`Answer::Snapshots`].
        Snapshots(()) = 24,

        /// Begins or resumes an upload. Answer: [`Answer::Upload`].
        BeginBlob(BeginBlob) = 30,
        /// Answer: [`Answer::Done`].
        PutPart(PutPart) = 31,
        /// Answer: [`Answer::Done`].
        CommitBlob(CommitBlob) = 32,
        /// Answer: [`Answer::Part`].
        GetPart(PartOf) = 33,
        /// The encrypted key of a file about to be opened. Answer: [`Answer::Key`].
        GetKey(Id) = 34,
        /// Keys of earlier epochs, to be encrypted anew after a removal. Answer: [`Answer::Keys`].
        OldKeys(OldKeys) = 35,
        /// Replaces keys by those of a later epoch; others are left alone. Answer: [`Answer::Done`].
        PutKeys(Vec<BlobKey>) = 36,
        /// Answer: [`Answer::Blobs`].
        Blobs(ListBlobs) = 37,
        /// Answer: [`Answer::Done`].
        DeleteBlobs(Vec<Id>) = 38,
        /// Answer: [`Answer::Done`].
        Keep(Keep) = 39,

        /// Opens a pairing slot for ten minutes. Answer: [`Answer::Slot`]. Not to be repeated.
        OpenSlot(()) = 50,
    }
}

variants! {
    Answer {
        Done(()) = 0,
        Session(Session) = 2,
        Slot(Slot) = 3,
        /// `None`: nothing has come in the time given.
        Message(Option<Vec<u8>>) = 4,
        Links(Links) = 10,
        Head(Head) = 11,
        Confirmation(Confirmation) = 12,
        Usage(Usage) = 13,
        Ends(Vec<End>) = 14,
        Appended(Appended) = 20,
        News(News) = 21,
        Snapshots(Vec<Snapshot>) = 24,
        Upload(Upload) = 30,
        Part(Vec<u8>) = 33,
        Key(Option<FileKey>) = 34,
        Keys(Vec<BlobKey>) = 35,
        Blobs(Vec<Blob>) = 37,
    }
}

variants! {
    Failure {
        /// Not a request, or against the rules of the call.
        Invalid(()) = 0,
        /// No such call, blob, slot…
        NotFound(()) = 1,
        /// Log in (again).
        Unauthorized(()) = 2,
        Denied(Denied) = 3,
        /// The invitation is used, revoked, expired or unknown.
        InviteGone(()) = 4,
        /// Exists with other contents, or is being changed right now.
        Conflict(()) = 5,
        /// The link does not continue the chain; the number of the last one. Fetch the rest and sign anew.
        ChainConflict(u64) = 6,
        /// The envelopes do not continue the log; the number it goes on with. Of a link that removes a device: its
        /// log is longer than the link says. Read it to the end, or ask for [`Call::Ends`], and sign anew; until
        /// then the server takes nothing from that device for a minute.
        LogConflict(u64) = 7,
        /// A signature or a rule of the chain is violated.
        Refused(()) = 8,
        /// An envelope or a key names a link or an epoch the server has not got: upload the chain first.
        NeedChain(()) = 9,
        /// Older records are gone: begin with the snapshots.
        Resync(()) = 10,
        /// Read all logs first.
        NotSynced(()) = 11,
        NoRoom(Limit) = 12,
        /// Parts are missing or the hash is wrong; in the second case the upload begins again.
        Incomplete(()) = 13,
        /// The server has lost the file. Whoever has it uploads it under the same id.
        FileLost(()) = 14,
        /// Too many attempts; wait so many seconds.
        SlowDown(u32) = 15,
        /// Maintenance: try again in so many seconds. Nothing is wrong.
        Maintenance(u32) = 16,
        /// The outcome is unknown: repeat.
        Internal(()) = 17,
        /// The generation has changed since [`Message::Hello`]: say hello again.
        GenerationChanged(()) = 18,
    }
}

code! {
    Denied {
        /// The space or the device is unknown.
        Unknown = 0,
        /// Another device has disconnected this one.
        Removed = 1,
        /// The administrator has blocked the device.
        Blocked = 2,
        /// The administrator has closed the access of this person.
        UserDisabled = 3,
        /// The server was restored from a backup: [`Call::Confirm`] first.
        NotConfirmed = 4,
    }
}

code! {
    /// Whose limit is exhausted.
    Limit { Space = 0, User = 1, Server = 2, Chain = 3, Spaces = 4, }
}

// ---------------------------------------------------------------- the server and logging in

structure! {
    Hello { statement: Vec<u8>, signature: [u8; 64], }
}

structure! {
    /// What the server says of itself, signed with the key that every link to the server names.
    Statement {
        /// The first field, whatever may follow in later versions.
        version: u32,
        /// The nonce of [`Message::Hello`].
        nonce: [u8; 32],
        /// To sign in [`Login`] or [`NewSpace`], once, within two minutes.
        challenge: [u8; 32],
        /// X25519 key for a [`Channel`].
        seal: [u8; 32],
        /// Milliseconds.
        at: u64,
        /// Random; another one after the server was restored from a backup.
        generation: Id,
        /// The moment of that backup, in milliseconds.
        restored_from: Option<u64>,
        /// What was written in the previous generation above this position is lost: upload it again.
        base_position: u64,
        /// What was written up to this position is in a verified backup, so its buffered copy may go.
        backed_up: u64,
        /// In how many days what is deleted has gone from the backups too. `None`: say that it is not known.
        deleted_after: Option<u32>,
        /// The server has moved to this address. Go there if it proves the same key.
        moved_to: Option<String>,
    }
}

impl Hello {
    pub fn sign(seed: &[u8; 32], statement: &Statement) -> Self {
        let statement = statement.encode();
        let signature = ed25519_sign(seed, &[STATEMENT_DOMAIN, &statement].concat());
        Self { statement, signature }
    }

    /// `server`: the key from the invitation. `None`: another server, an answer to somebody else, or an unknown
    /// version.
    pub fn verify(&self, server: &[u8; 32], nonce: &[u8; 32]) -> Option<Statement> {
        ed25519_verify(server, &[STATEMENT_DOMAIN, &self.statement].concat(), &self.signature).ok()?;
        let statement = Statement::decode(&self.statement).ok()?;
        (statement.nonce == *nonce && statement.version == VERSION).then_some(statement)
    }
}

structure! {
    #[derive(Copy)]
    DeviceOf { space: Id, device: Id, }
}

variants! {
    #[derive(Copy)]
    Who {
        Device(DeviceOf) = 0,
        /// By [`crate::keys::Recovery::locator`]; may only read the chain and append a link to it.
        Recovery(Id) = 1,
    }
}

structure! {
    Login { challenge: [u8; 32], who: Who, signature: [u8; 64], }
}

impl Login {
    fn message(server: &[u8; 32], challenge: &[u8; 32], who: &Who) -> Vec<u8> {
        domain(LOGIN_DOMAIN, |w| {
            w.array(3).bytes(server).bytes(challenge);
            who.write(w);
        })
    }

    /// `seed` of the device or of the recovery key. The signature is of no use at another server.
    pub fn sign(server: &[u8; 32], challenge: [u8; 32], who: Who, seed: &[u8; 32]) -> Self {
        let signature = ed25519_sign(seed, &Self::message(server, &challenge, &who));
        Self { challenge, who, signature }
    }

    pub fn verify(&self, server: &[u8; 32], key: &[u8; 32]) -> bool {
        ed25519_verify(key, &Self::message(server, &self.challenge, &self.who), &self.signature).is_ok()
    }
}

structure! {
    Session {
        /// Seconds.
        expires_in: u32,
        /// For a recovery key: the space it belongs to.
        space: Id,
        /// `false`: [`Call::Confirm`] first.
        confirmed: bool,
    }
}

structure! {
    NewSpace {
        challenge: [u8; 32],
        /// The token of the invitation; `None` for a further account of the same person.
        invite: Option<[u8; 16]>,
        /// Ed25519 key of the person. It proves nothing but the right to create spaces.
        member: [u8; 32],
        /// The first link of the chain.
        genesis: Vec<u8>,
        signature: [u8; 64],
    }
}

impl NewSpace {
    fn message(&self, server: &[u8; 32]) -> Vec<u8> {
        domain(MEMBER_DOMAIN, |w| {
            w.array(4).bytes(server).bytes(&self.challenge);
            self.invite.write(w);
            w.bytes(&sha256(&self.genesis));
        })
    }

    /// `seed` of the member key.
    pub fn sign(
        server: &[u8; 32],
        challenge: [u8; 32],
        invite: Option<[u8; 16]>,
        genesis: Vec<u8>,
        seed: &[u8; 32],
    ) -> Self {
        let mut new = Self { challenge, invite, member: ed25519_public(seed), genesis, signature: [0; 64] };
        new.signature = ed25519_sign(seed, &new.message(server));
        new
    }

    pub fn verify(&self, server: &[u8; 32]) -> bool {
        ed25519_verify(&self.member, &self.message(server), &self.signature).is_ok()
    }
}

// ---------------------------------------------------------------- connecting a device

structure! {
    Slot {
        /// The first three digits of the code, 0-999.
        slot: u32,
        /// Names this side in the calls that follow.
        ticket: Ticket,
    }
}

structure! {
    SendSlot {
        ticket: Ticket,
        /// The messages of this side are numbered from 0.
        index: u32,
        message: Vec<u8>,
    }
}

structure! {
    ReceiveSlot {
        ticket: Ticket,
        /// Which message of the other side.
        index: u32,
        /// How long to wait for it, in seconds.
        wait: u32,
    }
}

// ---------------------------------------------------------------- the chain

structure! {
    #[derive(Copy)]
    Head { seq: u64, hash: Hash, }
}

structure! {
    Links { links: Vec<Vec<u8>>, head: Head, }
}

structure! {
    Confirm { generation: Id, head: Head, }
}

variants! {
    #[derive(Copy)]
    Confirmation {
        Confirmed(()) = 0,
        /// The server knows fewer links: upload the rest, then confirm again.
        ServerBehind(Head) = 1,
        /// Another link at that number: stop, and show both to the user.
        Fork(Head) = 2,
    }
}

structure! {
    /// In bytes.
    Usage {
        /// Media and snapshots of this space, and everything else.
        blobs: u64,
        text: u64,
        /// All spaces of the person, and the administrator's limit for them.
        user: u64,
        user_limit: Option<u64>,
    }
}

// ---------------------------------------------------------------- logs

structure! {
    /// The last envelope of a device's log that is meant.
    #[derive(Copy)]
    Position { device: Id, seq: u64, }
}

structure! {
    /// An envelope and, if it frees space, [`crate::record::tag`] of its record.
    Outgoing { envelope: Vec<u8>, tag: Option<Id>, }
}

structure! {
    /// Consecutive envelopes of one log: all are accepted or none.
    Append {
        /// This device; after a restoration also others whose envelopes the server has lost.
        author: Id,
        /// Hash of the envelope before the first; zeros at the beginning of the log.
        prev: Hash,
        /// What this device has read of all other logs.
        base: Vec<Position>,
        envelopes: Vec<Outgoing>,
        /// Uploaded files these envelopes speak of. Files nobody speaks of are deleted after a day.
        pin: Vec<Id>,
    }
}

structure! {
    Appended {
        /// The last number of the log.
        last: u64,
        /// Pinned files that are not there.
        absent: Vec<Id>,
        /// Keep these envelopes until [`Statement::backed_up`] reaches this.
        position: u64,
    }
}

structure! {
    Wait {
        /// What this device has read of all logs, its own included.
        since: Vec<Position>,
        /// The last link it knows.
        chain: u64,
        /// If there is nothing new, wait for so many seconds, at most [`MAX_WAIT`].
        wait: u32,
    }
}

structure! {
    #[derive(Copy)]
    End { device: Id, last: u64, hash: Hash, }
}

structure! {
    News {
        /// Of the chain. Fetch new links before reading the envelopes.
        head: Head,
        /// In order within each log.
        envelopes: Vec<Vec<u8>>,
        /// The ends of all logs. One that is behind what this device has read: the server was rolled back.
        ends: Vec<End>,
        /// Nothing follows after `envelopes`.
        complete: bool,
    }
}

structure! {
    PutSnapshot { scope: Scope, blob: Id, covers: Vec<Position>, }
}

structure! {
    Snapshot { scope: Scope, device: Id, blob: Id, covers: Vec<Position>, }
}

// ---------------------------------------------------------------- files

structure! {
    #[derive(Copy)]
    FileKey { epoch: u32, wrapped: [u8; WRAPPED], }
}

structure! {
    #[derive(Copy)]
    BlobKey { blob: Id, key: FileKey, }
}

structure! {
    /// `size` of the encrypted file: [`crate::blob::sealed_size`].
    BeginBlob { blob: Id, size: u64, }
}

variants! {
    Upload {
        /// It is there already.
        Stored(()) = 0,
        /// The parts to send, in any order.
        Missing(Vec<u32>) = 1,
    }
}

structure! {
    PutPart { blob: Id, index: u32, part: Vec<u8>, }
}

structure! {
    PartOf { blob: Id, index: u32, }
}

structure! {
    /// `sha256` of the encrypted file; `key`: `None` for a snapshot.
    CommitBlob { blob: Id, sha256: Hash, key: Option<FileKey>, }
}

structure! {
    OldKeys { before: u32, after: Option<Id>, }
}

structure! {
    ListBlobs {
        after: Option<Id>,
        /// Only files the server has lost.
        lost: bool,
    }
}

structure! {
    Blob { blob: Id, size: u64, lost: bool, }
}

structure! {
    /// All files this device knows to be of use, once it has read everything up to `read`: the server deletes the
    /// others in a week. At most 100,000.
    Keep { read: Vec<Position>, blobs: Vec<Id>, }
}

#[cfg(test)]
#[path = "api_tests.rs"]
mod tests;
