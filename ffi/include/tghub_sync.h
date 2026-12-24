/* C ABI of the TGHub Sync client core (https://github.com/rozovm3/tghub-sync-core). MIT license.
 *
 * How to drive the engine and what its bytes mean: docs/engine.md. */
#ifndef TGHUB_SYNC_H
#define TGHUB_SYNC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TGSYNC_ABI_VERSION 3

/* ABI version of the linked core; a client refuses a core whose ABI differs from TGSYNC_ABI_VERSION. */
uint32_t tgsync_abi_version(void);

/* Core version, a static NUL-terminated UTF-8 string. Do not free. */
const char *tgsync_version(void);

/* Known-answer self-test of the primitives: 0 if all pass, otherwise the number of the first failure. */
int32_t tgsync_selftest(void);

/* ---------------------------------------------------------------- the engine
 *
 * One engine for one Telegram account. Calls for the same engine must not overlap; they may come from different
 * threads one after another. Different engines are independent. No function waits for anything, but one that merges
 * or encrypts much may take tens of milliseconds: use a background queue. */
typedef struct tgsync_engine tgsync_engine;

/* Results. After an error nothing has changed, except after TGSYNC_BROKEN. */
#define TGSYNC_OK 0
/* Not a command, or a value in it is not allowed. */
#define TGSYNC_INVALID 1
/* Fewer than TGSYNC_RANDOM random bytes, zeros, or the same ones as last time. */
#define TGSYNC_BAD_RANDOM 2
/* The record is longer than an envelope may carry. */
#define TGSYNC_TOO_LONG 3
/* Not now: the engine has not been started, has been started already, or has stopped. */
#define TGSYNC_STATE 4
/* The device is not a member of the scope. */
#define TGSYNC_SCOPE 5
/* This device was connected less than 24 hours ago: it may not disconnect others yet. */
#define TGSYNC_TOO_YOUNG 6
/* Too many codes have failed: wait. */
#define TGSYNC_TOO_MANY_ATTEMPTS 7
/* What was saved cannot be read. Close the engine. */
#define TGSYNC_DAMAGED 8
/* The engine cannot be used any more: close it and make another from what is saved. */
#define TGSYNC_BROKEN 9
/* A pointer is null that must not be. */
#define TGSYNC_ARGUMENT 10
/* Another call for this engine is running. This one did nothing. */
#define TGSYNC_BUSY 11
/* Not in use. */
#define TGSYNC_NOT_KNOWN 12

/* Bytes allocated by the core. */
typedef struct {
    uint8_t *data;
    size_t size;
} tgsync_buffer;

/* A new engine. user: the id of the Telegram account. server: 32 bytes, the key of the server from the invitation.
 * Returns NULL if server is NULL. Free it with tgsync_close. */
tgsync_engine *tgsync_open(uint64_t user, const uint8_t *server);

/* Gives the engine a row that was saved, in any order, before the first tgsync_call. Rows of the class "lazy" may be
 * left out. The bytes are copied. */
int32_t tgsync_load(tgsync_engine *engine, const uint8_t *key, size_t key_size, const uint8_t *value,
                    size_t value_size);

/* How many random bytes a call needs. */
#define TGSYNC_RANDOM 8192

/* One command in, one output out. now_ms: Telegram's time in milliseconds. random: at least TGSYNC_RANDOM bytes fresh
 * from the system's generator for secrets, new ones for every call. Nothing passed in is kept.
 *
 * On TGSYNC_OK output holds the encoded output: free it with tgsync_buffer_free. Otherwise it is empty. What it
 * held before is not freed. The first call finishes the loading and may return TGSYNC_DAMAGED. */
int32_t tgsync_call(tgsync_engine *engine, uint64_t now_ms, const uint8_t *random, size_t random_size,
                    const uint8_t *command, size_t command_size, tgsync_buffer *output);

/* Overwrites and frees the bytes and empties the buffer, so that a second time does no harm. NULL is allowed. */
void tgsync_buffer_free(tgsync_buffer *buffer);

/* Drops the engine. No call may be running, and none may follow. NULL is allowed. */
void tgsync_close(tgsync_engine *engine);

#ifdef __cplusplus
}
#endif

#endif
