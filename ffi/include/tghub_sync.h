/* C ABI of the TGHub Sync client core (https://github.com/rozovm3/tghub-sync-core). MIT license. */
#ifndef TGHUB_SYNC_H
#define TGHUB_SYNC_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TGSYNC_ABI_VERSION 1

/* ABI version of the linked core; a client refuses a core whose ABI differs from TGSYNC_ABI_VERSION. */
uint32_t tgsync_abi_version(void);

/* Core version, a static NUL-terminated UTF-8 string. Do not free. */
const char *tgsync_version(void);

/* Known-answer self-test of the primitives: 0 if all pass, otherwise the number of the first failure. */
int32_t tgsync_selftest(void);

#ifdef __cplusplus
}
#endif

#endif
