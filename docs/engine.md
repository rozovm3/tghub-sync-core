# Driving the engine

The engine is everything between a client and its owner's server, for one Telegram account: login, the chain of
devices, encryption, the logs, merging, snapshots, pairing, files, warnings. It has no network, clock, randomness, disk
or threads of its own. The client supplies them, and translates its storage to and from *records*.

The C ABI is in [`ffi/include/tghub_sync.h`](../ffi/include/tghub_sync.h). A client in Rust uses
`tghub_sync_core::engine` directly: `Loading`, `Engine::handle`, `Command`, `Output`.

What goes in and out is defined, with a comment on every field, in these files. They are the reference; this page does
not repeat them.

- [`core/src/engine/types.rs`](../core/src/engine/types.rs): commands, outputs, events, warnings;
- [`core/src/record.rs`](../core/src/record.rs): records, that is copies of messages, versions, erasures, settings.

## In short

```
engine = tgsync_open(user, server_key)
for each saved row: tgsync_load(engine, key, value)

call(command):                        # always on the same serial queue
    out = tgsync_call(engine, telegram_time_ms, 8192 fresh random bytes, encode(command))
    1. handle out.events, in order
    2. save out.changes, all in one transaction
    3. start out.tasks; when one ends, whatever came of it: call(Answer(task.id, result))
    4. set one timer for out.wake, in place of the last one: call(Tick)

call(Listen(true))                    # the application is in use
call(Listen(false))                   # it went to the background
tgsync_close(engine)
```

That is the whole loop. Everything below is about its parts.

### The order matters

1. **Events before changes.** Once the changes are saved the engine will not tell of the same thing again. If the
   application dies between the two, it does, so handling an event twice must do no harm. If the client's messages and
   the rows are in one database, one transaction for both is best. If not, handled means **saved**: messages that are only
   in memory, to be written later, are lost if the application dies after the rows were saved.
2. **Changes before tasks.** An envelope is saved before it is sent. Otherwise a crash could give one number in the log
   to two different records, and the other devices would take this one for a forger.
3. If saving fails, **start no tasks**: close the engine and open it again from what is saved.

An output must be dealt with before the next call. There may be changes and events in the output of any command.

### Threads

Calls for one engine must not overlap, and their outputs must be handled in the order of the calls. The simplest way is
one serial background queue per account. It need not always be the same thread. If two calls do overlap, the second one
returns `TGSYNC_BUSY` and does nothing. Engines of different accounts are independent.

A call never waits for anything. One that merges a page of news or encrypts a part of a file can take tens of
milliseconds, so keep it off the main thread. Tasks run outside the queue; only their answers go through it.

### Time

`now_ms` is **Telegram's** time, as the client already computes it from the server's answers, not the clock of the
device. Tokens, retention, the order of settings and all pauses depend on it. Before the client has reached Telegram it
may give the clock of the device. If that turns out to be far ahead, the engine sends nothing and deletes nothing for good
until the time is right, and dates again what was changed meanwhile.

### Random bytes

At least 8192 bytes for every call, from the system's generator for secrets (`SecRandomCopyBytes`, `SecureRandom`,
`BCryptGenRandom`), never saved and never used twice. Zeros and the same bytes as in the last call are refused
(`TGSYNC_BAD_RANDOM`), but nothing worse can be recognised.

## Encoding

The subset of deterministic CBOR (RFC 8949, section 4.2.1) in [`core/src/cbor.rs`](../core/src/cbor.rs):

| In Rust | In bytes |
|---|---|
| `structure!` | array of all its fields in order |
| `variants!` | array `[number, value]` |
| `code!` | its number |
| `u32`, `u64` | unsigned integer with the shortest head |
| `bool` | integer 0 or 1 |
| `[u8; N]`, `Vec<u8>`, `Id`, `Hash` | byte string |
| `String` | text string, UTF-8 |
| `Vec<T>` of anything else | array |
| `Option<T>` | null, or the value |
| `()` | empty array |
| `Scope` | integer: 0 `Main`, 1 `Sensitive` |

All lengths are definite, there are no maps, tags, floats or negative numbers. The decoder accepts only the one shortest
encoding, so a general CBOR library needs its canonical mode. A reader and a writer for this subset are some hundred
lines; compare yours with these commands:

<!-- Checked by a test in ffi/src/lib.rs. -->

| Command | Bytes |
|---|---|
| `Tick(())` | `820080` |
| `Listen(true)` | `820201` |
| `Answer(Answered { task: 1000, result: None })` | `8201821903e8f6` |
| `Answer(Answered { task: 1, result: Some([1, 2]) })` | `82018201420102` |
| `Record(Merged { scope: Main, body: EraseMessages(EraseMessages { peer: Peer { kind: Channel, id: 42 }, ids: [MsgId { date: 1700000000, id: 7 }, MsgId { date: 1700000000, id: 300 }], until: None }) })` | `821482008202838202182a82821a6553f10007821a6553f10019012cf6` |

Lists that stand for sets must be **sorted and without repetitions**, or the command is `TGSYNC_INVALID`:
`EraseMessages.ids`, `EraseVersions.keys`, `EraseMedia.ids` and `kinds`, `Evict.blobs`, and the entities of a text. Byte
strings are compared byte by byte, structures field by field. (`Text::new` shows which entities are dropped.)

## What to save

**"Empty" is not "cannot be read".** If a store answers with an error (the keychain while the telephone is locked, a
database that is busy), do not load the engine at all: try again later. Whatever is missing when it loads is taken as
gone, and the rows that no longer fit are deleted. Only a store that answers and has nothing is empty.

`Output::changes` are rows of one table from bytes to bytes, for each account. `value` null deletes the row. The client
must not interpret them.

| Class | Where | At the start |
|---|---|---|
| `Plain` 0 | the encrypted database; as private as the saved messages themselves | give it to `tgsync_load` |
| `Secret` 1 | the keychain, or in the database wrapped with a key from it | give it to `tgsync_load` |
| `Lazy` 2 | as `Plain`; these are larger | leave it out: the engine asks with `Load` |

Any order will do. The class of a key never changes. If the secrets are in another store than the rest, there is no
common transaction: write the new secrets **first**, then the transaction with the rest, delete the old secrets last, and
only then start the tasks. The engine can go on from whatever is left if the power fails in between.

**If one of the two stores is empty**, or both do not belong together, give the engine whatever is there, as always. It
will not take half of an identity for a whole one: it begins as a new engine, has the remaining rows deleted (in the
first output, so make a call) and says `NotConnected`. Then offer to connect the device again. This happens

- when the power failed during `Create` or `Join`. If the device had been accepted by then, the list of devices has one
  that nobody uses: the user can disconnect it. After `Create` the space may exist already without a device that can
  open it: then the administrator has to give another invitation;
- on iOS after the application was deleted and installed again, because the keychain outlives it.

If only single secrets are missing, the engine gets them from the links again, and starts an upload anew that has lost
its key. The file must still be there.

**Keep the rows out of every backup and copy of the device** (iCloud, Android's backup, a copy of the folder on
Windows). An engine that starts from old rows, or two that start from the same ones, sign two different logs. The others
notice that and stop with `LogFork` until that device is disconnected. A new or restored device is connected with a code; its data comes from the server.

`TGSYNC_DAMAGED` at the start: rows are changed, or belong to another account or server. Delete them all and connect the device again. The client's
own messages are not affected.

## Tasks

At most three run at once, and they are independent of each other. **Every task needs exactly one `Answer`**, also one
that has failed (`result: None`); the engine decides when to try again. After a restart there are no tasks: the first
call gives them anew. A task may name an earlier one in `replaces`: cancel that request if it is easy. Its answer is no
longer needed, and is ignored if it comes.

**`Send`**: `POST` `body` to `https://<server>/v1` with `Content-Type: application/cbor`, and answer with the body of
the response, *whatever the HTTP status*. No connection, an invalid certificate or more than `timeout` seconds: `None`. Do
not follow redirects and do not send cookies. The body is encrypted for the server's key, inside of TLS: no proxy or
antivirus can read it, and it goes out once, so do not let the HTTP library repeat a request. Limit the length of a
response (16 MiB is ample). One of these requests is a *long poll*, for which the server takes up to 50 seconds. If the
client's HTTP library has its own shorter timeout, raise it.

**`Load`**: answer with an encoded array of the values of these rows, in the order of the keys, null for a missing one.

**`Read`**: a piece of a file, exactly `length` bytes. With `upload`: from the file of that message. Without: from what
has been written so far of the download `blob`.

## Commands, by occasion

### Starting

Nothing happens until an account has a space. There are two ways to one:

- **The first device**: `Create` with the token of the invitation. `Event::Member` gives a secret of the person: keep it
  in the keychain, and pass it as `member` (with `invite: None`) for further accounts of the same person, which then
  need no invitation. If `Warning::InviteGone` comes, call `Create` again with another token. That may also happen to a
  space that has long been in use, if the server was restored from a backup that does not know the person: the space
  stays the same one, and everything is sent again.
- **A further device**: `Join` with the code shown on a connected one, see below.

`session` describes this device as Telegram's list of sessions does; `hash` is the session's hash as other sessions see
it. The user will compare it.

At every later start, load the rows and call `Listen`. The first output repeats what the client may show all the time:
`Devices` with what is still `pending`, `Stopped` if the engine is stopped, and the warnings `Unreadable` and
`NotUnderstood` if they still hold. `LeftOut`, `Withheld`, `Silent`, `NoRoom`, `NoSnapshot` and `DeletedAfter` come when
the engine meets them again, once it has reached the server. All other warnings tell of something that has happened and
come once: keep them until the user has seen them. Uploads and downloads go on by themselves; giving the same `Upload`
or `Download` again changes nothing, so a client that does not remember may repeat it.

A start does not bring the messages again, nor what was `Erased` or `Gone`. A client that may have lost some of its own
calls `Show(None)`.


`Listen(true)` when the application is in use: the engine reads what is new and then keeps a call open for more, so
news arrive at once. `Listen(false)` when it is not: the engine finishes reading and sending and rests. In a background
job, call `Listen(false)` and carry on until an output leaves no task running; `Event::Synced` says that everything has
been read. Either one also forgets the pauses after failures, so call it when the network comes back.

### Saving

`Record` for everything the client saves, right after saving it: `Copy` (a deleted message), `Version` (a replaced one),
`OwnClear`, `Seen`, the erasures, `Evict`. Settings go through `Set`, files through `Upload`; the other kinds of records
are the engine's own.

- The record is safe as soon as the changes of that output are saved, without a network and even while the engine is
  stopped. It waits in a queue, whose length is `Output::queued`.
- What is known already is not sent again, so all that was saved before Sync was switched on can simply be passed, in
  portions: pause while `queued` is in the thousands.
- **Never pass on what came as an event**, except what the user brings back (see `Gone`). It would do no harm to the data,
  but double the work of all devices.
- `TGSYNC_TOO_LONG`: such a message stays on this device only.
- Records of the service chat 777000 are `TGSYNC_INVALID`. Do not save secret chats: there is no kind for them.
- The engine keeps settings and the time of each by itself. Pass a setting when the user changes it, not at every start.
- `Seen` marks go out at once, further ones after 3 seconds, of each chat only the last one, or earlier together with
  another record. During those seconds no task may be running: so before the application is closed or suspended, call
  `Listen(false)` and go on, with the timer, until `queued` is 0, but no longer than about 5 seconds: without a network, or
  with a full server, it stays above that. What has not gone by then goes after the next start.

**Erasing.** `ids` lists what this device has. With `until` (now, in seconds) it also covers what other devices have
saved by then and not sent yet: use it for "delete everything in this chat". Erasing a message erases its versions. Two
things to know: `until` alone does not erase versions of a message of which nobody has a copy, so list the keys of such
versions in `EraseVersions`; and an erased message does not come back, even if another device saves it later.

**Erasing media.** A message whose media is erased stays, and may be edited or deleted later. So say in `EraseMedia`
when it was erased: `until` is now, in seconds, by the same clock as `captured`. For `ids` the engine takes no later
time than its own. Of the messages in `ids` it erases the media of what was saved **not later than that** (`captured <=
until`, of each version and of the copy); what is saved later keeps its media. `kinds` has nothing to do with `ids`:
with `kinds`, `until` also covers media of these kinds in the whole chat, of copies and versions. Media of other kinds
stays, also in the same message. Without `until` all media of the messages in `ids` is erased, also what is saved later.
So was everything erased before there were times, and it stays so.

- Pass the whole list in one record: the engine cuts it, and every piece keeps `until`.
- **`ids` takes the films with the photos.** So if the user erases media of one kind only, name in `ids` no message of
  which any version or the copy has media of another kind. `kinds` reaches those.
- If the time of something in `ids` is still to come, because some clock was ahead, the engine erases all media of that
  message, whenever it is saved. `Merged` comes for it without `until`.

`Evict` removes files from the server only, to make room there. Devices keep theirs.

**How long the server keeps things** (`KeepCopies`, `KeepMedia`). A term takes effect a week after each device has heard
of it, on whichever device it was set, because it may be the work of a stolen one and cannot be undone. After every
change, also to a longer one, nothing leaves the server for its age for a week. If the change that made a term longer is
taken back with a disconnected device, a device that had seen it makes it again in its own name, with the date it had:
too much is kept rather than too little. A shorter term that somebody has set later than that stays. So `Setting` may
come with the longer term. Say so beside the setting. To make room at once there are `Evict` and the erasures.

### Handling events

`Merged` carries the *joined* state after records of several devices, to be put **in place of** what the client has:

| Body | What to do |
|---|---|
| `Copy` | insert or replace this message; its text may be fuller than your own. **If the text was another one, keep that too**, see below |
| `Version` | insert or replace; the key is the message, the date and the hash of the text (`Version::key`) |
| `EraseMessages` | delete `ids` for good, with their versions and media, whether shown or hidden |
| `EraseMedia` | delete the files of `ids` for good, keep the messages. With `until` only those of versions and copies with `captured <= until`, by the `captured` that `Merged` has brought; without it all |
| `EraseVersions` | delete these versions for good |
| `Seen` | put it in place of the mark, also if it is lower: what a stolen device had marked may go back; it must never cause a request to Telegram |
| `File` | the file of this message is on the server and can be fetched |
| `Evict` | the files with these ids are not on the server any more; keep your own. Compare the ids: it may be the file that another one has replaced a week ago |

`EraseMedia` always comes with empty `kinds`: `until` is about the messages in `ids`, never about the whole chat. It comes
after the copies and versions of the same output, because `captured` may just have become earlier: another device had
saved the same before. For the same reason it may come again for a message, as `Erased` or as `Merged`. Compare anew each
time.

A message is named by its chat, **the date Telegram gave it** and its id. Never take the date of an edit, nor the local
time of a message that is just being sent: one message would get two names. A message is seen if its date and id are
not later than those in `Seen::last`; do not compare the id alone.

**Another text for the same message.** Two devices may have saved a message with different words, honestly or not. All
devices agree on one of the texts, and `Merged` with a `Copy` brings that one, also when this device has saved another.
The engine does not say that there was another, nor does it keep that. So before replacing a copy, compare the texts:

- If they differ, keep the earlier one beside the new one, with a note whether this device has saved it itself, and show
  both. A text that is there already is not kept twice. This is not about edits: those are a `Version` each.
- Do not pass the earlier text on by yourself.
- If the message is `Gone`, hide all its texts. Let the user choose which one to bring back, and pass that with `Record`.
- `Erased` hides all of them. `Merged` with `EraseMessages`, or the user erasing the message on this device, deletes all
  of them for good.

**What another device has erased** comes twice, because the erasure may be the work of a stolen device:

| Event | What to do |
|---|---|
| `Erased(EraseMessages, EraseMedia, EraseVersions)` | stop showing it, everywhere (chat, search, notifications, export), but **keep the texts and files** |
| `Merged` with the same | a week later, up to a day more: delete them now |
| `Returned` with the same | the erasure does not count any more: show it all again, and pass what of it this device has saved itself once more, texts with `Record` and files with `Upload`. Its files count as not on the server until `Merged` brings their `File`, in the same output if they still are. `Erased` may follow it all the same, if it turns out that whoever had the erasure taken back was not to be trusted |

- Media of one message may have been erased several times, each time up to another `until`. Each comes as `Erased`, and as
  `Merged` a week later, by itself. `Returned` gives back all that is hidden up to its `until`; if an earlier erasure
  still counts, `Erased` or `Merged` with that `until` follows in the same output.
- `Returned` with `EraseMedia` may come without any device being disconnected. Media of a kind that was erased in the whole
  chat goes by the copy and the versions of a message: if one with such media is erased itself, or turns out to have been
  saved earlier, or another device had saved a film before it, less is erased than was told. What still is follows in the
  same output, so handle the events in their order.
- What the user erases on this very device is deleted at once: do so when you pass the record. `Merged` comes for it
  directly, also for what other devices had erased there before.
- **Do not promise more than that.** On this device it is gone at once. On the others it disappears as soon as they are
  online, and is deleted there about a week after that. "Deleted on all devices" would be wrong until then. The server
  keeps deleted files for a week, in case a stolen device had them deleted, and has backups as well: `DeletedAfter` says
  how many days that is together. **It holds for files only.** Texts leave the server when its snapshots from before the
  erasure have been replaced, and nobody can say when that is.
- Only the engine counts these days. Do not delete erased messages by a rule of your own, and keep "free up space" away
  from them until `Merged` comes.

When a stolen device is disconnected, part of what it has written does not count any more, and the engine makes its
state anew from the server. Then what was erased may come back, with `Returned`, or as a `Copy` like any other if this
device had deleted it already. And something may be `Gone`, because it came from that device. It may come right after
`Returned` for the same message:

| `Gone` | What to do |
|---|---|
| `Message` | **If this device has saved this copy or version itself, keep it and pass it with `Record` once more, and its file with `Upload`.** Until then its file counts as not on the server, though no event says so. Otherwise stop showing it, but keep it with its media |
| `File` | the message stays. If the file is this device's own, pass it with `Upload` once more; if it came by `Download`, stop showing it, but keep it |
| `Seen` | forget the mark |
| `Setting` | the default again |

**What is `Gone` is for the user to decide.** The engine says it once and remembers nothing of it: it cannot know whether
a message was made up, or whether the disconnection was itself the work of a stolen device. So

- keep the hidden texts and files, **without any term**, and leave them out of the chat, search, notifications and export.
  Save the mark in the same transaction as the rows of that output: it is not told again. That `Show` does not name
  such a message is no reason to delete it;
- fetch the files that are not here at once with `Download`, by the `File` record that had come with `Merged`;
- say on the screen of Sync how many there are and name the devices in `Gone::by` ("37 messages were hidden after Pixel 8
  had been disconnected"). Those are the devices of which something does not count any more; the names are in
  `Event::Devices`. If there are several, each of the messages came, as a rule, from one of them, but from which one is not known:
  name all, and keep the list with the message, so that the user can tell honest ones from what was made up. Show the
  messages there, and offer two ways:
  - **Bring back:** pass each message with `Record`, as if this device had saved it, then its file: with `Upload`
    (`again: true`) if it is here, otherwise with `Record` the `File` record that had come with `Merged`. The server
    keeps the file for a week after the disconnection for certain; later the message may come back without it. Show the
    messages at once; the other devices get `Merged`. What somebody has erased meanwhile stays erased,
    and what is older than `KeepCopies` allows stays on this device.
  - **Delete:** delete them here. Other devices ask their user themselves. To delete them everywhere, pass
    `EraseMessages` as well.
- When `Merged` comes for a hidden message, because another device has brought it back or had it too, show it again.
- When `Merged` comes with an erasure of it, delete it, like any other.
- Each device has only what it had before. Let the user decide before the last of the old ones is replaced.
- Show the terms (`KeepCopies`, `KeepMedia`) as well and ask the user to confirm them: they may be longer now than the
  user wants. Pass them with `Set` if the user wants others.

A hidden message needs one mark, whether it was `Erased` or is `Gone`; the last event about it counts. If the user says
that they have not disconnected the device `Event::Removed` or `Event::Distrusted` has named, offer to disconnect the
one in `by` with `since`. That does not bring back what is hidden; the user does. And if a stolen device had
disconnected others, look at those as well: what they did counts until they are disconnected with `since` too.

So the client has to remember of every copy and version whether it has saved it itself: when several devices see the
same deletion, only the record of the quickest is sent, and that may have been the stolen one. Note in the same
transaction as the event that it is to be passed again. Copies that may be missing only because they were too old for
the server (`KeepCopies`) are not reported as gone, with one exception: on a device that was off while another one was
disconnected and `KeepCopies` was short for a time, old messages of the user can be `Gone` as well, and `Gone::by` names
the disconnected device all the same. So do not say that it wrote them for certain, and let the user look at the messages
before deleting them.

`Hidden`: do not show this copy; it came about only because the user cleared the chat on another device. An unknown
message in an erasure is normal.

**`Setting`** carries the value that counts now. Take it over, and never answer it with `Set`. It does not mean that
somebody has just changed something:

- It comes with every change, also if the value is the one that was there already, and on the device that has made the
  change as well: a second `Set` with 1 is told on all other devices too. A device that was off may hear only of the last
  of several changes. So keep the last common value of each setting, and compare: what the same value means for a device
  that has its own is for the client to say.
- It comes for **all** settings, though nobody has changed them, with `Show`, when a device begins to read, and when a
  state is made anew after a device was disconnected with `since`. A start, a new snapshot or a restored server alone
  bring none.
- **An older value may come back**, and then counts:
  - what an untrusted device had set is taken back: the value from before is there again;
  - for Ghost Mode (`Ghost`, but not `Silent` and the `Lock…` ones; `Exception` for reading and typing) the more private
    of two values wins if they were set without knowing of each other. So a device that was off and had switched it on before it
    heard of "off" switches it on again for all when it comes back, though "off" is newer. If the user switches it off
    again after that, it stays off;
  - a term may become the longer one again, see above;
  - if a server was restored from a backup and a device is disconnected with `since` before all others have been online,
    an older value may be there until they have. This follows from how it works; it has not been tried.

`Show(None)` repeats the whole state as such events, in pages: after switching Sync on again, or when the client has
lost its own database. `Shown` ends each page and carries the argument for the next one.

### Connecting a device

```
connected device                               new device
Invite(false)
Event::Code: show the 9 digits and the time
                                               Join { code, session }
Event::Asks(session): "Connect this device?"
Approve(true)
Event::Devices                                 Event::Paired, and it begins to read
```

`Join` and `Create` need the same `user` and server key; give the address and the key to the new device together with
the code, for example in a QR code. Spaces and hyphens in the code do not matter.

- Nothing secret leaves the connected device before `Approve(true)`. Show name, platform and time of the login from
  `Asks`, and let the user compare them with the other screen.
- A code is good for one attempt. After `PairingFailed` show a new one with `Invite`. After three failures in an hour
  `Invite(false)` returns `TGSYNC_TOO_MANY_ATTEMPTS`. Tell the user that somebody may be interfering, and use
  `Invite(true)` only if they insist.
- `StopPairing` when the screen is closed, on either side.
- For the first 24 hours a new device can neither connect others nor disconnect them (`TGSYNC_TOO_YOUNG`), except with
  `ended: true`. Only the device that made the space can connect others at once: use that one on the first day.

### Disconnecting

`Revoke`: the engine changes the secret of the space, so what is written from then on is closed to that device. What it
has read stays with it. `ended: true` is for a device whose Telegram session has ended; check that in Telegram's list of
sessions first. `Event::Removed` on the other devices asks for the same comparison: if `ended` is claimed and the
session is still there, warn the user. Afterwards the engine encrypts the keys of all files anew and tells the server
which files are needed, by itself; `Rewrap` and `Cleanup` do the same at any other time. Until the server has taken the
link, the device is `pending` in `Event::Devices`.

**A stolen device.** Two things, in this order, also in what the client says:

1. **Disconnecting it is always possible**, however long ago the theft was, with a moment or without one. It gets
   nothing that is written from then on, the secret of the space changes, and it can connect nobody.
2. **What it has written can be taken back only if the theft is noticed within a week.** After that some or all of it may
   stay. Then `StillCounts` comes, and that is all that is different.

`Revoke` with `since`, in milliseconds: ask the user when they last had it. What the device has written later is taken
back on all devices: false copies, erasures, settings. This needs two links; the engine adds the second one after the
first, also if the application ends in between. `Event::Removed` comes with the first and `Event::Distrusted` with the
second, on every device, if there was something to take back. Files the device has deleted from the server and keys it has
replaced come back with the first. Every device then looks which files are missing or cannot be opened, and `Missing`
asks for them. Always ask for the moment, also after months: only with it do those go that the device has connected.

- What counts is what a device still trusted had read of its log before that moment, never the times it wrote itself:
  either this device, to some minutes, or others by their daily reports. What it wrote after that but before the moment
  is lost as well, up to a day of it or more if no other device was in use: then `Gone` and the devices that have the
  same bring it back. So let the user do this on the device that has been in use most.
- `StillCounts` right after the command: this device does not know what the other had written by then, because it had not
  read its log yet, or because more than about a month has passed. It is disconnected, with what it has connected, but
  what it has written stays, unless the reports of the others, once they are here, say how far it went. Another device
  may know more: let the user name the same moment there, which works for a device that has been disconnected already.
  `TGSYNC_NOT_KNOWN` does not come any more.
- What it has erased comes back within a week. After that the other devices have deleted it, and only what is still in a
  snapshot or a log on the server can return.
- It works also for a device that has been disconnected already, so it can be done later.
- Why a week: that long the server keeps a snapshot from before the theft with all records since, deleted files and
  replaced keys, and that long the other devices keep what was erased. After it the server may have only snapshots with
  what is to be taken back: then it stays (`StillCounts`). Say so where a device is disconnected as stolen.
- Whatever the stolen device has connected since that moment is disconnected as well, with all that those have connected,
  and nothing of it counts. `AlsoRemoved` names them on the device that does this, and each gets its own
  `Event::Removed`. Show the list: if one of them is honest, the user connects it again. What it had connected earlier
  stays.
- `NothingSince`: the device is gone, but as far as is known it had written nothing after that moment, so nothing was
  taken back.
- A device younger than 24 hours cannot do this, not even with `ended`.

**The recovery key.** This version cannot set one, but a later one may, or somebody who has a stolen device.
`Event::Recovery` says that a key was set, replaced, dropped or is void, and `by` which device (empty: by the key
itself). It comes for earlier changes too when a device is connected. Whoever has the key can read what is written from
then on, disconnect every device and take over the space, so on `Set` and `Replaced` ask the user whether it was them.
If not, let them disconnect the device in `by` with `since`: a key that this device, or one it has connected since
then, has brought is void with it, however long ago that was, and `Void` comes. In the same way a stolen
device can make a key void that another device has brought. Only a key that came with the space is safe from that, so a
later version should make it together with the space.

`Leave` disconnects this device. It first sends what waits, so keep calling the engine until `Stopped(Left)`. If the
server has taken nothing for an hour, the device leaves all the same, and `Unsent` before it says how many records only
this device has. After `Stopped(Left)` close the engine and delete all rows.

`Revoke` and `Leave` work also after `LogFork`, `LogLost`, `Rollback` and `Damaged`, if it was a log that could not be
read: they go on like `Resume`, and the link goes out before anything else is read. So a device cannot keep the others
from disconnecting it. If the chain itself cannot be read, they are `TGSYNC_STATE`.

### Files

`Uploads(true)` when the settings, the network and the power allow uploads; it is `false` after every start. Downloads
are not affected by it.

**Upload.** Take the SHA-256 of the file, piece by piece, and pass `Upload`. The engine asks for the pieces with `Read`,
encrypts them and sends them. Until `Uploaded` or `FileFailed` the file must stay as it is. It is resumed after a
restart. Neither of them comes if there is nothing left to do: the file is there already, or was removed from the server
on purpose, or its message or its media has been erased. A file for which there is no room does not hold up smaller ones.

With `again: true` a file takes the place of the one that is there. The old one stays until the new one has come, and if
that never happens, for good. Then it is kept for another week, as the new one may be taken back with its device. So for
a while both need room. If there is none, `NoRoom` comes, the old one stays, and the new one is tried again every hour; to
make room at once pass `Evict` for the old one. Once the new one is there, an `Evict` for it takes the replaced ones of
that message along. Only if the new one is smaller does the old one go before it, with the larger ones it has replaced. If
another message uses one of those, it stays and counts for this one again, also if the server has lost it. Then the next
`Missing`, after the engine has looked for lost files again, puts that right.

**Download.** Pass the `File` of the event in `Download`. `Part` brings pieces, in order: write each at `offset` of a
temporary file. That file is complete only with `Downloaded`: only then has the whole been checked, so do not open it
earlier. After a restart the engine reads back what it had and goes on, so keep the temporary file, and make sure that
it is on the disk before the changes are saved. If it is lost, answer `Read` with `None`. `FileFailed`: delete it.

Several messages may have the same file, with the same id. Pass `Download` for each that is to have it: they come one
after the other, each from the beginning and with its own `Downloaded` or `FileFailed`. Only the one that is coming is
remembered over a restart. So pass `Download` again then for all that have not come; for one that is coming that changes
nothing.

`Cancel` stops both for one message. `Missing`: the server has lost a file, or what it has cannot be opened, as this
device or another one has found (`FileFailed(Wrong)` there); if it is here, `Upload` with `again: true`.
`Cleanup` finds files on the server that no record speaks of, and `Usage` asks for the used space. A device that cannot
read everything does not know that: then `Cleanup` is `TGSYNC_SCOPE`, or ends without having done anything.

### Now and then

`Held` with the numbers and sizes of what this device holds, for example once a day. They are in the daily report the
other devices see (`Event::Reported`). The engine writes and compares those reports by itself.

## Warnings and stops

A `Warning` is to be shown and changes nothing. It may come again after a restart.

| Warning | To the user |
|---|---|
| `Server` | the server does not have the key from the invitation, or another version: check the address, update |
| `Restored` | the server was restored from a backup: look at the devices and at what was deleted since |
| `Moved` | no question: use this address from now on. The engine checks the key again |
| `NoRoom` | which limit is reached. Records wait on the device; erasing still works |
| `Denied` | the administrator has closed the access |
| `InviteGone` | ask the administrator for another invitation and pass it with `Create`; nothing saved is lost |
| `Withheld`, `Silent` | the server keeps back records of a device, or nothing has been heard of it for 14 days |
| `NotUnderstood` | update TGHub on this device; what it has kept is read then, and comes as `Merged` |
| `NotRemoved` | the device is still connected: try again. The engine goes on trying if the server holds something back |
| `StillCounts` | what the device wrote since the moment named could not be taken back: check the settings and the last erasures by hand. The engine goes on trying if only the server has refused it. It also comes when the state could not be made anew for three days or more, because the server had nothing to make it from: then what there is stays |
| `Unreadable` | some records of this device cannot be read here, others can perhaps. Until this device has got them from another one's snapshot it writes none itself. If nobody can read them, disconnect the device that wrote them with `since` |
| `Contradicts` | the device `by` says that the log of the device `log` is another one than this device has read. One of the two is wrong, or the server shows them different things. Everything goes on. If other devices warn of the same `by`, look at that one first |
| `LeftOut` | one of these devices has changed the secret and not given it to this one, which cannot read new records. If the user knows nothing of it, disconnect them: that also gives everybody a new secret |
| `Unsent` | so many records of this device have not reached the server, and it has left |
| `AlsoRemoved` | these devices go too, because the one that is not trusted has connected them: connect the honest ones again |
| `NothingSince` | the device is disconnected and there was nothing to take back. If something is wrong all the same, repeat it with an earlier moment |
| `NotConnected` | what was saved of Sync was not whole. The client's own messages are not affected: connect the device again |
| `NoSnapshot` | older messages cannot be read from the server, or a state cannot be made anew; it tries again |
| `Clock` | something is dated in the future, or the time given to the engine is more than ten minutes ahead of the server's: then this device sends and reads nothing until it is right |

`Stopped` is serious: nothing is sent or read until `Resume`, though `Record` still works. The reason is saved.

| Stop | What to do |
|---|---|
| `Left`, `Removed` | delete the rows; what the client has saved stays. To go on, connect the device again |
| `LogLost` | delete the rows, connect the device again, then pass everything saved with `Record` |
| `LogFork` | there are two logs of this device: its rows were copied or restored, or somebody has its keys, or the server is not honest. Disconnect it; the others go on with `Resume` |
| `Fork`, `Rollback`, `Damaged` | the server, or whoever has broken into it, shows devices different things. Do not hide it and do not resume without asking: the owner has to look at the server. `Resume` tries once more |

What a device says of others, in its reports and snapshots, stops nobody. The device that connects a new one is trusted
by that one: if it gives it something wrong, only the new one stops.

## Limits of this version

- Only the scope `Main`. A device connected with a code does not join `Sensitive`.
- There is no recovery key: if all devices are lost, so is the content of the server. And any device that has been
  connected for 24 hours can disconnect all others. If a stolen one has done that, there is no way back into the space,
  and whoever has it can read what was on the server. Nothing is lost on the other devices: after `Stopped(Removed)`
  delete the rows, keep everything the client has saved, `Create` a new space with a new invitation, connect the other
  devices to it, and pass everything with `Record` and `Upload`, on each of them.
- If the server is restored from a backup, nobody brings back what a disconnected device had written after it: a device
  that had not read that yet will never have it.
- The secret in `Event::Member` is not passed to other devices.
- **Name the moment of a theft rather too early than too late.** A device that the stolen one had connected before that
  moment stays connected, what it says counts, and no warning tells of it. Look through the list of devices after a
  theft.
- If two devices have been stolen, disconnect both, each with its `since`. What the one says counts until then, also
  after the other is gone.
- What was erased in the last week may become visible again after a stolen device has been disconnected. Erase it again.
- As long as a stolen device is connected it can make the others upload their files again and again. That costs data and
  time, and ends when it is disconnected. After two devices have been disconnected shortly after each other, some files
  may be uploaded once more too.
- What a stolen device has written can be taken back for certain only within a week. After that the server may have
  nothing from before it, and after about a month nobody knows any more what it had written by the moment named: then all
  of that stays. So it does if the chain of links has no room for anything but removals. Disconnecting the device is
  possible at any time.
- A server that works together with a thief can let a link with a false date pass, or keep a disconnection back. It can
  also let the log of a device end before everything the snapshots begin from. Then what the thief has erased stays
  erased on the devices as well. The server of TGHub Sync refuses such an end.
- What a stolen device has dated in the future counts early on a device whose own clock is far ahead, until that date or
  until the stolen one is disconnected with `since`.
- A stolen device can end the log of an honest one that has left. What only that one had saved is then hidden everywhere
  until the user brings it back, on each device what this device has. A file that no device has fetched can be
  brought back for certain only within a week.
- If a stolen device has saved the same message as an honest one, with other words, a device that is connected later has
  only the text all have agreed on. The other one is where the client has kept it.
- A term that a stolen device had made longer stays so after it is disconnected, also over a shorter one of the user,
  until the user sets it again. That costs only space.
- The whole merged state is in memory, though no files are: about 60 MB for 50 000 messages of 170 bytes, and twice as
  much on top while a device is being connected. The first state comes in one output, about 20 MB for as many. It was
  tried with up to 60 000 messages, not on a telephone. By calculation several hundred thousand need hundreds of MB, on
  every device and as long as the engine runs. `KeepCopies` limits that.
- An erasure by time counts up to the moment the client names. Take the date of a message for it, not that of a clock.
  For the media of the messages in `ids` it is the clock, corrected by Telegram's, because `captured` is.
- What is erased up to a moment is told by the clocks of the devices. If the one that has saved something was ahead of
  the one that erases it, by more than the time between, and the latter has not heard of it yet, that media stays. Of a
  version several devices have saved the earliest time counts, so one right clock is enough. A copy or version dated more than
  a day ahead waits, and an erasure dated more than 5 minutes ahead erases at first only what is there.
- `EraseMedia` speaks of all media of a message up to a moment. So if the photos of a chat are erased by `kinds`, and a
  message had a film before a copy or version with a photo, other devices are not told of that photo, or the film would
  go too. Its file leaves the server, and `Show` does not bring it, but a device that has it goes on showing it.
  `Upload` does nothing for it; if the erasure no longer counts, because its device was disconnected, nothing says that
  it can be passed again.
- With `KeepCopies`, media too old for the snapshots that was erased by `kinds`, not by `ids`, may be shown again on other
  devices if a device is disconnected within a week after. Erase it again.
- If one device erases versions up to a moment (`until`), and another one then erases their message and is disconnected
  with `since`, one of the devices may show these versions again and the others not. Erase them again.
- With `KeepCopies`, a version whose media was erased leaves the snapshots in time. If a device that was off all the while
  then saves the same version as new, a device connected since shows it with its media. To rule that out, erase the
  version, not only its media.
- A device with a core from before there were times takes every `EraseMedia` with `ids` for one without a time, and so
  does whoever starts from its snapshot. Update all devices.
- For a core before this rule about kinds, a photo in the copy takes the films of the message with it. Such a device hides
  them and deletes its own a week later, and its update does not bring them back; nor does whoever starts from its
  snapshot show them. If it is the one that erases, they leave the server too. Update all devices before erasing by
  `kinds`.
- With `again: true` an older core takes the old file off the server before it uploads the new one, also from other
  messages with the same file, as this one does if the new one is smaller. If the upload fails, neither is there.
- If the server has lost a file, the first answer to `Missing` counts, also if that device has only a smaller one. Whoever
  has the larger one but was off is not asked any more; `Upload` with `again: true` there puts it in place.
- If a device with an older core evicts a file within a week after it has replaced another one, that other one counts
  again on all devices: `File` tells of it, and it stays on the server until it is evicted too. An `Evict` from this core
  names both, and older ones follow it.
- What a newer core writes and an older one does not know, such as a setting added later, the older one keeps, passes on
  in its own snapshots, and reads after its update. Until then `Cleanup` does nothing there, and the setting has no effect.
- If another device erases media up to a moment far ahead and is never disconnected, the devices may differ until then:
  each erases at once what was saved before it heard of it. A file that one of them still shows can leave the server
  after a week.
- In a build with `panic = "abort"`, such as this workspace's release profile, a bug in the core ends the process
  instead of returning `TGSYNC_BROKEN`.
