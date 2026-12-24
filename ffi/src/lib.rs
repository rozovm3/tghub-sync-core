//! C ABI of the TGHub Sync client core. Every symbol starts with `tgsync_`; the header is `include/tghub_sync.h`, and
//! `docs/engine.md` says how to use it.
//!
//! No panic crosses the boundary: it is caught, and the engine refuses all further calls. Where the core is built with
//! `panic = "abort"`, as in this workspace's release profile, it ends the process instead. Pointers are taken as the
//! header says; whatever can be checked is checked.

use std::cell::UnsafeCell;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};

use tghub_sync_core::engine::{Command, Engine, Error, Loading};
use zeroize::Zeroize;

/// Version of the C ABI. A client refuses a core whose ABI it does not know.
pub const ABI_VERSION: u32 = 3;

static VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "\0");

/// ABI version (`TGSYNC_ABI_VERSION` in the header).
#[unsafe(no_mangle)]
pub extern "C" fn tgsync_abi_version() -> u32 {
    ABI_VERSION
}

/// Core version as a static NUL-terminated UTF-8 string; the caller must not free it.
#[unsafe(no_mangle)]
pub extern "C" fn tgsync_version() -> *const core::ffi::c_char {
    VERSION.as_ptr().cast()
}

/// Known-answer self-test: 0 if every vector passed, otherwise the number of the first failure.
#[unsafe(no_mangle)]
pub extern "C" fn tgsync_selftest() -> i32 {
    match tghub_sync_core::selftest::run() {
        None => 0,
        Some(failure) => failure as i32,
    }
}

// ---------------------------------------------------------------- the engine

/// `TGSYNC_OK` and the errors of the header.
const OK: i32 = 0;
const ARGUMENT: i32 = 10;
const BUSY: i32 = 11;

fn code(error: Error) -> i32 {
    match error {
        Error::Invalid => 1,
        Error::Random => 2,
        Error::TooLong => 3,
        Error::State => 4,
        Error::Scope => 5,
        Error::TooYoung => 6,
        Error::TooManyAttempts => 7,
        Error::Damaged => 8,
        Error::Broken => 9,
        Error::NotKnown => 12,
    }
}

enum Stage {
    /// Until the first call.
    Loading(Box<Loading>),
    Running(Box<Engine>),
    Broken,
}

/// `tgsync_engine` of the header.
pub struct Handle {
    /// Calls must not overlap. If they do, the later one is refused rather than spoiling everything.
    busy: AtomicBool,
    stage: UnsafeCell<Stage>,
}

/// `tgsync_buffer` of the header: what the core has allocated, until [`tgsync_buffer_free`].
#[repr(C)]
pub struct Buffer {
    data: *mut u8,
    size: usize,
}

impl Buffer {
    const EMPTY: Self = Self { data: ptr::null_mut(), size: 0 };

    fn new(bytes: Vec<u8>) -> Self {
        let bytes = Box::leak(bytes.into_boxed_slice());
        Self { data: bytes.as_mut_ptr(), size: bytes.len() }
    }
}

/// `None`: no bytes, though some were announced.
///
/// # Safety
/// `data` is null or points to `size` readable bytes that nobody changes meanwhile.
unsafe fn bytes<'a>(data: *const u8, size: usize) -> Option<&'a [u8]> {
    if data.is_null() {
        return (size == 0).then_some(&[]);
    }
    // SAFETY: as above; no object is larger than this.
    (size <= isize::MAX as usize).then(|| unsafe { slice::from_raw_parts(data, size) })
}

/// Runs `work` on what the handle holds, alone and without letting a panic out.
///
/// # Safety
/// `handle` is null or came from [`tgsync_open`] and has not been closed.
unsafe fn with(handle: *const Handle, work: impl FnOnce(&mut Stage) -> i32) -> i32 {
    // SAFETY: as above.
    let Some(handle) = (unsafe { handle.as_ref() }) else { return ARGUMENT };
    if handle.busy.swap(true, Ordering::Acquire) {
        return BUSY;
    }
    // SAFETY: `busy` was not set, so there is no other reference, and it is set until this one is gone.
    let stage = unsafe { &mut *handle.stage.get() };
    let result = catch_unwind(AssertUnwindSafe(|| work(&mut *stage))).unwrap_or_else(|_| {
        *stage = Stage::Broken;
        code(Error::Broken)
    });
    handle.busy.store(false, Ordering::Release);
    result
}

/// A new engine for a Telegram account and the server with this Ed25519 key. Null if `server` is.
///
/// # Safety
/// `server` is null or points to 32 readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgsync_open(user: u64, server: *const u8) -> *mut Handle {
    // SAFETY: as above.
    let Some(server) = (unsafe { bytes(server, 32) }).and_then(|server| server.try_into().ok()) else {
        return ptr::null_mut();
    };
    let Ok(loading) = catch_unwind(|| Box::new(Loading::new(user, server))) else { return ptr::null_mut() };
    let stage = UnsafeCell::new(Stage::Loading(loading));
    Box::into_raw(Box::new(Handle { busy: AtomicBool::new(false), stage }))
}

/// Gives the engine one saved row, before the first [`tgsync_call`].
///
/// # Safety
/// `engine` as in [`with`], `key` and `value` as in [`bytes`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgsync_load(
    engine: *mut Handle,
    key: *const u8,
    key_size: usize,
    value: *const u8,
    value_size: usize,
) -> i32 {
    // SAFETY: as above.
    let (key, value) = unsafe { (bytes(key, key_size), bytes(value, value_size)) };
    let (Some(key), Some(value)) = (key, value) else { return ARGUMENT };
    let load = |stage: &mut Stage| match stage {
        Stage::Loading(loading) => loading.row(key, value).map_or_else(code, |()| OK),
        Stage::Running(_) => code(Error::State),
        Stage::Broken => code(Error::Broken),
    };
    // SAFETY: as above.
    unsafe { with(engine, load) }
}

/// The only way to talk to the engine: one encoded command in, one encoded output out.
///
/// # Safety
/// `engine` as in [`with`], `command` and `random` as in [`bytes`]; `output` is null or may be written to.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgsync_call(
    engine: *mut Handle,
    now_ms: u64,
    random: *const u8,
    random_size: usize,
    command: *const u8,
    command_size: usize,
    output: *mut Buffer,
) -> i32 {
    if output.is_null() {
        return ARGUMENT;
    }
    // SAFETY: as above. So that it may be freed whatever comes of the call.
    unsafe { output.write(Buffer::EMPTY) };
    // SAFETY: as above.
    let (random, command) = unsafe { (bytes(random, random_size), bytes(command, command_size)) };
    let (Some(random), Some(command)) = (random, command) else { return ARGUMENT };
    let mut result = Vec::new();
    let call = |stage: &mut Stage| {
        let engine = match started(stage) {
            Ok(engine) => engine,
            Err(error) => return code(error),
        };
        let done = Command::decode(command).map_err(Error::from);
        match done.and_then(|command| engine.handle(now_ms, random, command)) {
            Ok(output) => {
                result = output.encode();
                OK
            }
            Err(error) => code(error),
        }
    };
    // SAFETY: as above.
    let code = unsafe { with(engine, call) };
    if code == OK {
        // SAFETY: as above.
        unsafe { output.write(Buffer::new(result)) };
    }
    code
}

fn started(stage: &mut Stage) -> Result<&mut Engine, Error> {
    if let Stage::Loading(_) = stage {
        let Stage::Loading(loading) = std::mem::replace(stage, Stage::Broken) else { return Err(Error::Broken) };
        *stage = Stage::Running(Box::new(loading.finish()?));
    }
    match stage {
        Stage::Running(engine) => Ok(engine),
        _ => Err(Error::Broken),
    }
}

/// Frees what [`tgsync_call`] has returned, after overwriting it, and empties the buffer: a second time does no harm.
///
/// # Safety
/// `buffer` is null or points to a buffer from [`tgsync_call`] or one of zeros.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgsync_buffer_free(buffer: *mut Buffer) {
    // SAFETY: as above.
    let Some(buffer) = (unsafe { buffer.as_mut() }) else { return };
    let Buffer { data, size } = std::mem::replace(buffer, Buffer::EMPTY);
    if !data.is_null() {
        // SAFETY: it was made of just such a box.
        let mut bytes = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(data, size)) };
        bytes.zeroize();
    }
}

/// Drops the engine. Nothing is lost by it that has been handed out to be saved.
///
/// # Safety
/// `engine` is null or came from [`tgsync_open`]; no call is running and none may follow.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn tgsync_close(engine: *mut Handle) {
    if !engine.is_null() {
        // SAFETY: as above.
        let engine = unsafe { Box::from_raw(engine) };
        let _ = catch_unwind(AssertUnwindSafe(|| drop(engine)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tghub_sync_core::chain::Session;
    use tghub_sync_core::engine::{Action, Answered, Create, Merged, Output, RANDOM};
    use tghub_sync_core::keys::Scope;
    use tghub_sync_core::record::{Body, EraseMessages, MsgId, Peer, PeerKind};

    #[test]
    fn abi() {
        assert_eq!(tgsync_abi_version(), 3);
        assert_eq!(tgsync_selftest(), 0);
        let version = unsafe { core::ffi::CStr::from_ptr(tgsync_version()) };
        assert_eq!(version.to_str().unwrap(), tghub_sync_core::VERSION);
        let header = include_str!("../include/tghub_sync.h");
        assert!(header.contains(&format!("#define TGSYNC_ABI_VERSION {ABI_VERSION}\n")));
        for name in ["abi_version", "version", "selftest", "open", "load", "call", "buffer_free", "close"] {
            assert!(header.contains(&format!("tgsync_{name}(")), "{name}");
        }
        assert!(header.contains(&format!("#define TGSYNC_RANDOM {RANDOM}\n")));
        for (name, code) in [("BROKEN", code(Error::Broken)), ("ARGUMENT", ARGUMENT), ("BUSY", BUSY)] {
            assert!(header.contains(&format!("#define TGSYNC_{name} {code}\n")), "{name}");
        }
    }

    fn call(engine: *mut Handle, seed: u8, command: &[u8]) -> (i32, Option<Output>) {
        let mut buffer = Buffer::EMPTY;
        let random = [seed; RANDOM];
        let (now, random) = (1_790_000_000_000, random.as_slice());
        let (data, size) = (command.as_ptr(), command.len());
        let code = unsafe { tgsync_call(engine, now, random.as_ptr(), random.len(), data, size, &mut buffer) };
        let output = unsafe { bytes(buffer.data, buffer.size) }.unwrap();
        let output = (code == OK).then(|| Output::decode(output).unwrap());
        unsafe {
            tgsync_buffer_free(&mut buffer);
            tgsync_buffer_free(&mut buffer);
        }
        (code, output)
    }

    fn create() -> Vec<u8> {
        let (platform, device_model) = ("test".into(), "Phone".into());
        let session = Session { hash: 1, date_created: 1_789_000_000, api_id: 1, platform, device_model };
        Command::Create(Create { invite: None, member: None, session }).encode()
    }

    #[test]
    fn an_engine_through_the_boundary() {
        let server = [7; 32];
        let engine = unsafe { tgsync_open(1001, server.as_ptr()) };
        let (code, output) = call(engine, 1, &create());
        assert_eq!(code, OK);
        let output = output.unwrap();
        assert!(matches!(output.tasks[0].action, Action::Send(_)));
        assert_eq!(call(engine, 1, &create()).0, 2, "the same random bytes");
        assert_eq!(call(engine, 2, b"nonsense").0, 1);
        assert_eq!(unsafe { tgsync_load(engine, ptr::null(), 0, ptr::null(), 0) }, 4, "too late");
        unsafe { tgsync_close(engine) };

        // What was saved gives the same engine again.
        let engine = unsafe { tgsync_open(1001, server.as_ptr()) };
        for change in &output.changes {
            let (key, value) = (&change.key, change.value.as_ref().unwrap());
            let code = unsafe { tgsync_load(engine, key.as_ptr(), key.len(), value.as_ptr(), value.len()) };
            assert_eq!(code, OK);
        }
        let listen = Command::Listen(true).encode();
        let (code, output) = call(engine, 3, &listen);
        assert_eq!((code, output.unwrap().tasks.len()), (OK, 1));
        unsafe { tgsync_close(engine) };

        // Of another account.
        let engine = unsafe { tgsync_open(1002, server.as_ptr()) };
        let codes = output_codes(engine, &[(b"i".to_vec(), vec![0x80]), (b"?".to_vec(), vec![])]);
        assert_eq!(codes, [8, 8]);
        unsafe { tgsync_close(engine) };
    }

    fn output_codes(engine: *mut Handle, rows: &[(Vec<u8>, Vec<u8>)]) -> Vec<i32> {
        let load = |(key, value): &(Vec<u8>, Vec<u8>)| unsafe {
            tgsync_load(engine, key.as_ptr(), key.len(), value.as_ptr(), value.len())
        };
        rows.iter().map(load).collect()
    }

    #[test]
    fn the_examples_in_the_guide() {
        let peer = Peer { kind: PeerKind::Channel, id: 42 };
        let ids = [7, 300].map(|id| MsgId { date: 1_700_000_000, id }).to_vec();
        let body = Body::EraseMessages(EraseMessages { peer, ids, until: None });
        let commands = [
            Command::Tick(()),
            Command::Listen(true),
            Command::Answer(Answered { task: 1000, result: None }),
            Command::Answer(Answered { task: 1, result: Some(vec![1, 2]) }),
            Command::Record(Merged { scope: Scope::Main, body }),
        ];
        let guide = include_str!("../../docs/engine.md");
        for command in commands {
            let hex: String = command.encode().iter().map(|byte| format!("{byte:02x}")).collect();
            assert!(guide.contains(&format!("| `{hex}` |\n")), "{command:?}: {hex}");
        }
    }

    #[test]
    fn nothing_is_not_an_engine() {
        unsafe {
            assert!(tgsync_open(1, ptr::null()).is_null());
            assert_eq!(tgsync_load(ptr::null_mut(), ptr::null(), 0, ptr::null(), 0), ARGUMENT);
            tgsync_close(ptr::null_mut());
            tgsync_buffer_free(ptr::null_mut());
            let engine = tgsync_open(1, [7; 32].as_ptr());
            assert_eq!(tgsync_load(engine, ptr::null(), 1, ptr::null(), 0), ARGUMENT);
            let nowhere = ptr::null_mut();
            assert_eq!(tgsync_call(engine, 0, ptr::null(), 0, ptr::null(), 0, nowhere), ARGUMENT);
            tgsync_close(engine);
        }
    }

    #[test]
    fn a_panic_stays_inside() {
        let engine = unsafe { tgsync_open(1, [7; 32].as_ptr()) };
        assert_eq!(unsafe { with(engine, |_| panic!("on purpose")) }, 9);
        assert_eq!(call(engine, 1, &create()).0, 9);
        // One call from within another.
        let engine_again = engine;
        let inner = |_: &mut Stage| call(engine_again, 2, &create()).0;
        assert_eq!(unsafe { with(engine, inner) }, BUSY);
        unsafe { tgsync_close(engine) };
    }
}
