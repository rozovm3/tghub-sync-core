//! The engine: everything between the building blocks of this crate and a client, for one Telegram account. A client
//! only translates its own storage to and from [`crate::record`], sends bytes by HTTPS, saves bytes, and supplies
//! random bytes and Telegram's time. How to drive it, step by step: `docs/engine.md`.
//!
//! There is one entry, [`Engine::handle`]: a [`Command`] goes in, an [`Output`] comes out. The engine does nothing by
//! itself. The caller must deal with an output in this order:
//!
//! 1. [`Output::events`]: put merged records, received parts of files and so on into the client's own storage;
//! 2. [`Output::changes`]: save all of them in one transaction;
//! 3. [`Output::tasks`]: only then send the requests, and bring every result back with [`Command::Answer`].
//!
//! That order is what makes a crash harmless. An envelope is saved before it is sent, so after a restart the same bytes
//! go out under the same number. A record is confirmed to the server only after it was saved; a crash before that makes
//! the engine read it, and tell of it, again, so handling an event twice must do no harm.
//!
//! Why a module of the core and not a crate of its own: it is made of the core's parts that are not public (the codec,
//! the entries of a state), and all three clients need both or neither.
//!
//! Why commands and outputs are encoded values rather than dozens of functions: the clients have to read and write
//! records in this very encoding anyway, so the C ABI is four functions, and one JNI method is enough on Android.

mod types;

pub use types::*;
