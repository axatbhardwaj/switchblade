// One-shot OAuth loopback callback (RFC 8252) with PKCE S256 (RFC 7636). Linux-internal.
#pragma once

#include <stddef.h>
#include <stdint.h>

#define SB_LOOPBACK_DEF_TIMEOUT_MS 120000u

typedef enum {
    SB_LOOPBACK_PENDING = 0,
    SB_LOOPBACK_CODE,        // result.code is set, and result.iss when the server sent one
    SB_LOOPBACK_OAUTH_ERROR, // result.error is set, for example "access_denied"
    SB_LOOPBACK_TIMEOUT,
    SB_LOOPBACK_FAILED,      // the listener itself broke
} SbLoopbackStatus;

typedef struct {
    SbLoopbackStatus status;
    char             code[2049];
    char             iss[513];
    char             error[129];
} SbLoopbackResult;

typedef struct SbLoopback SbLoopback;

// Values for the authorize and token requests. Secret: never log them.
typedef struct {
    uint16_t    port;      // redirect_uri is http://127.0.0.1:<port>/callback
    const char *state;     // 24 random bytes, base64url
    const char *challenge; // S256 of verifier
    const char *verifier;  // 32 random bytes, base64url
} SbLoopbackParams;

// base64url(SHA-256(verifier)), without padding.
void sb_loopback_challenge(const char *verifier, char out[44]);

// Listen on 127.0.0.1 until one callback carries the right state or timeout_ms passes (0: the default).
// notify (optional) runs once on the worker thread when the status leaves PENDING, so it should only
// wake the owner. It never runs after sb_loopback_close returns, and must not call it.
SbLoopback *sb_loopback_start(uint32_t timeout_ms, void (*notify)(void *ctx), void *ctx);
SbLoopbackParams sb_loopback_params(const SbLoopback *lb);
SbLoopbackStatus sb_loopback_poll(SbLoopback *lb, SbLoopbackResult *out);

// Cancel if still pending, join the worker, wipe the secrets and free lb. Required after every start.
void sb_loopback_close(SbLoopback *lb);
