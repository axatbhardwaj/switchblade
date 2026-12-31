// DesktopHost ops for the T3 Code sign-in callback: one loopback listener at a time.
#define _GNU_SOURCE
#include "os_linux_internal.h"
#include "os_linux_loopback.h"

static pthread_mutex_t g_t3_oauth_mu = PTHREAD_MUTEX_INITIALIZER;
static SbLoopback     *g_t3_oauth = NULL;

// Wake the event loop, which polls the listener on its next pass.
static void t3_oauth_wake(void *ctx) {
    uint64_t host = (uint64_t)(uintptr_t)ctx;
    if (host != 0uLL && !gui2_linux_shell_is_headless(host)) {
        gui2_linux_shell_post_menu(host, SWITCHBLADE_MENU_HTTP_READY, 0);
    }
}

// Copy the finished record, or nothing when it was cut short or does not fit.
static uint64_t t3_oauth_put(uint8_t *buf, uint64_t cap, const char *rec, size_t rec_cap, int len) {
    if (len <= 0 || (size_t)len >= rec_cap || (uint64_t)len > cap) return 0uLL;
    memcpy(buf, rec, (size_t)len);
    return (uint64_t)len;
}

// Writes `port<TAB>state<TAB>challenge<TAB>verifier`. Secret: never log it.
uint64_t switchblade_mac_t3_oauth_start(uint64_t host, uint64_t timeout_ms, uint8_t *buf, uint64_t cap) {
    if (!buf || timeout_ms > UINT32_MAX) return 0uLL;
    pthread_mutex_lock(&g_t3_oauth_mu);
    sb_loopback_close(g_t3_oauth);
    g_t3_oauth = sb_loopback_start((uint32_t)timeout_ms, t3_oauth_wake, (void *)(uintptr_t)host);
    uint64_t n = 0uLL;
    if (g_t3_oauth) {
        SbLoopbackParams p = sb_loopback_params(g_t3_oauth);
        char rec[192];
        int len = snprintf(rec, sizeof(rec), "%u\t%s\t%s\t%s", (unsigned)p.port, p.state, p.challenge, p.verifier);
        n = t3_oauth_put(buf, cap, rec, sizeof(rec), len);
        explicit_bzero(rec, sizeof(rec));
        explicit_bzero(&p, sizeof(p));
        if (n == 0uLL) {
            sb_loopback_close(g_t3_oauth);
            g_t3_oauth = NULL;
        }
    }
    pthread_mutex_unlock(&g_t3_oauth_mu);
    return n;
}

// Writes `P`, `C<TAB>code<TAB>iss`, `E<TAB>error`, `T` or `F`. The listener refuses control characters,
// so a value never holds a tab. Returns 0 when no sign-in is running.
uint64_t switchblade_mac_t3_oauth_poll(uint64_t host, uint8_t *buf, uint64_t cap) {
    (void)host;
    if (!buf) return 0uLL;
    pthread_mutex_lock(&g_t3_oauth_mu);
    uint64_t n = 0uLL;
    if (g_t3_oauth) {
        SbLoopbackResult res;
        char rec[sizeof(res.code) + sizeof(res.iss) + 8u];
        int len = 0;
        switch (sb_loopback_poll(g_t3_oauth, &res)) {
            case SB_LOOPBACK_PENDING:     len = snprintf(rec, sizeof(rec), "P"); break;
            case SB_LOOPBACK_CODE:        len = snprintf(rec, sizeof(rec), "C\t%s\t%s", res.code, res.iss); break;
            case SB_LOOPBACK_OAUTH_ERROR: len = snprintf(rec, sizeof(rec), "E\t%s", res.error); break;
            case SB_LOOPBACK_TIMEOUT:     len = snprintf(rec, sizeof(rec), "T"); break;
            case SB_LOOPBACK_FAILED:      len = snprintf(rec, sizeof(rec), "F"); break;
        }
        n = t3_oauth_put(buf, cap, rec, sizeof(rec), len);
        explicit_bzero(rec, sizeof(rec));
        explicit_bzero(&res, sizeof(res));
    }
    pthread_mutex_unlock(&g_t3_oauth_mu);
    return n;
}

uint64_t switchblade_mac_t3_oauth_cancel(uint64_t host) {
    (void)host;
    pthread_mutex_lock(&g_t3_oauth_mu);
    bool had = g_t3_oauth != NULL;
    sb_loopback_close(g_t3_oauth);
    g_t3_oauth = NULL;
    pthread_mutex_unlock(&g_t3_oauth_mu);
    return had ? 1uLL : 0uLL;
}
