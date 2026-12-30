// OAuth loopback callback, PKCE S256, and debug URL redaction tests (no display or internet required).
//
// Build and run:
//   clang -std=c11 -O2 -Wall -Wextra -Werror \
//     -Ilibs/gui2/linux -Ilibs/ui/mac -Ilibs/switchblade_host/mac \
//     tests/oauth_loopback_linux_test.c libs/gui2/linux/os_linux.c \
//     libs/gui2/linux/os_linux_apps.c libs/gui2/linux/os_linux_procs.c \
//     libs/gui2/linux/os_linux_loopback.c libs/gui2/linux/os_linux_updater_verify.c \
//     -lpthread -o .build/oauth_loopback_linux_test && .build/oauth_loopback_linux_test
#define _GNU_SOURCE
#include "os_linux_loopback.h"
#include "os_linux_updater_internal.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

uint64_t switchblade_mac_open_url(const uint8_t *url, uint64_t url_len);
uint64_t switchblade_mac_open_app_url(const uint8_t *path, uint64_t path_len);

static int g_failures = 0;
static atomic_int g_notified = 0;

// Record the failure and leave the current test so later tests still report.
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
        goto done; \
    } \
} while (0)

// Link stubs for unrelated shell, clipboard, and icon modules.
uint64_t gui2_linux_shell_set_panel_height(uint64_t host, uint64_t h_pt, bool sync_tx) {
    (void)host; (void)h_pt; (void)sync_tx; return 1uLL;
}
void gui2_linux_shell_post_menu(uint64_t host, int32_t menu_id, int32_t val) {
    (void)host; (void)menu_id; (void)val;
}
uint64_t switchblade_mac_ax_paste_back(uint64_t h, const uint8_t *b, uint64_t l, uint64_t cb) {
    (void)h; (void)b; (void)l; (void)cb; return 0u;
}
bool gui2_linux_find_desktop_icon(const char *p, char *o, uint64_t sz) {
    (void)p; (void)o; (void)sz; return false;
}
void switchblade_http_shutdown(uint64_t host) { (void)host; }

// Stand in for libc poll and recv so a test can hold the worker back, as a busy machine would. Only the
// worker polls more than two descriptors or calls recv.
static atomic_int g_stall_after_poll_ms = 0;
static atomic_int g_stall_before_recv_ms = 0;

static struct timespec ms_to_timespec(int ms) {
    return (struct timespec){ .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
}

int poll(struct pollfd *fds, nfds_t n, int timeout_ms) {
    struct timespec ts = ms_to_timespec(timeout_ms);
    int r = ppoll(fds, n, timeout_ms < 0 ? NULL : &ts, NULL);
    struct timespec stall = ms_to_timespec(atomic_load(&g_stall_after_poll_ms));
    if (r > 0 && n > 2u) (void)nanosleep(&stall, NULL);
    return r;
}

ssize_t recv(int fd, void *buf, size_t len, int flags) {
    struct timespec stall = ms_to_timespec(atomic_load(&g_stall_before_recv_ms));
    (void)nanosleep(&stall, NULL);
    return recvfrom(fd, buf, len, flags, NULL, NULL);
}

static void on_done(void *ctx) { atomic_fetch_add((atomic_int *)ctx, 1); }

static int count_entries(const char *dir) {
    int n = 0;
    DIR *d = opendir(dir);
    if (!d) return -1;
    while (readdir(d)) n++;
    closedir(d);
    return n;
}

static int dial(uint32_t addr, uint16_t port) {
    struct sockaddr_in sa = {
        .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(addr),
    };
    struct timeval tv = { .tv_sec = 3 };
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

// Send raw bytes and return the HTTP status, 0 for no reply, or -1 when nothing listens.
static int send_raw(uint16_t port, const char *req) {
    int fd = dial(INADDR_LOOPBACK, port);
    if (fd < 0) return -1;
    char resp[2048] = { 0 };
    size_t len = 0u;
    (void)send(fd, req, strlen(req), MSG_NOSIGNAL);
    for (;;) {
        ssize_t r = read(fd, resp + len, sizeof(resp) - 1u - len);
        if (r <= 0) break;
        len += (size_t)r;
    }
    close(fd);
    return strncmp(resp, "HTTP/1.1 ", 9) == 0 ? atoi(resp + 9) : 0;
}

// GET a target where every "$S" is replaced by the expected state.
static int get(const SbLoopbackParams *p, const char *target) {
    char req[4096];
    size_t o = (size_t)snprintf(req, sizeof(req), "GET ");
    for (const char *c = target; *c; c++) {
        if (c[0] == '$' && c[1] == 'S') {
            o += (size_t)snprintf(req + o, sizeof(req) - o, "%s", p->state);
            c++;
        } else {
            req[o++] = *c;
        }
    }
    snprintf(req + o, sizeof(req) - o, " HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", (unsigned)p->port);
    return send_raw(p->port, req);
}

static SbLoopbackStatus wait_done(SbLoopback *lb, SbLoopbackResult *out, int ms) {
    SbLoopbackStatus st = sb_loopback_poll(lb, out);
    for (int i = 0; i < ms / 5 && st == SB_LOOPBACK_PENDING; i++) {
        (void)poll(NULL, 0, 5);
        st = sb_loopback_poll(lb, out);
    }
    return st;
}

static bool is_base64url(const char *s, size_t len) {
    return strlen(s) == len && strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_") == len;
}

static void test_pkce_vector(void) {
    // RFC 7636 Appendix B.
    static const char kVerifier[] = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    char hex[65], challenge[44];
    LinuxSha256Ctx ctx;
    sb_upd_sha256_init(&ctx);
    sb_upd_sha256_update(&ctx, (const uint8_t *)kVerifier, sizeof(kVerifier) - 1u);
    sb_upd_sha256_final_hex(&ctx, hex);
    CHECK(strcmp(hex, "13d31e961a1ad8ec2f16b10c4c982e0876a878ad6df144566ee1894acb70f9c3") == 0);
    sb_loopback_challenge(kVerifier, challenge);
    CHECK(strcmp(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") == 0);
    printf("PASS test_pkce_vector\n");
done:;
}

static void test_params(void) {
    char want[44];
    SbLoopback *b = NULL;
    SbLoopback *a = sb_loopback_start(0u, NULL, NULL);
    CHECK(a != NULL);
    b = sb_loopback_start(0u, NULL, NULL);
    CHECK(b != NULL);
    SbLoopbackParams pa = sb_loopback_params(a), pb = sb_loopback_params(b);
    CHECK(pa.port != 0u && pb.port != 0u && pa.port != pb.port);
    CHECK(is_base64url(pa.verifier, 43u) && is_base64url(pa.challenge, 43u) && is_base64url(pa.state, 32u));
    sb_loopback_challenge(pa.verifier, want);
    CHECK(strcmp(pa.challenge, want) == 0);
    CHECK(strcmp(pa.verifier, pb.verifier) != 0 && strcmp(pa.state, pb.state) != 0);
    // Bound to 127.0.0.1 alone: a wildcard listener would also answer on 127.0.0.2.
    int other = dial(INADDR_LOOPBACK + 1u, pa.port);
    if (other >= 0) close(other);
    CHECK(other < 0);
    printf("PASS test_params\n");
done:
    sb_loopback_close(a);
    sb_loopback_close(b);
}

static void test_rejects_then_accepts_once(void) {
    static const struct { int status; const char *target; } kBad[] = {
        { 400, "/callback?code=c&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
        { 400, "/callback?code=c&state=$Sx" },
        { 400, "/callback?code=c&state=" },
        { 400, "/callback?code=c" },
        { 400, "/callback?error=access_denied" },
        { 400, "/callback?error=access_denied&state=wrong" },
        { 400, "/callback?code=c&code=d&state=$S" },
        { 400, "/callback?code=c&%63ode=d&state=$S" },
        { 400, "/callback?code=c&state=$S&state=$S" },
        { 400, "/callback?code=c&state=wrong&state=$S" },
        { 400, "/callback?error=a&error=b&state=$S" },
        { 400, "/callback?code=c&state=$S&iss=http://a&iss=http://a" },
        { 400, "/callback?code=c&error=access_denied&state=$S" },
        { 400, "/callback?code=&state=$S" },
        { 400, "/callback?state=$S" },
        { 400, "/callback?code=%zz&state=$S" },
        { 400, "/callback?code=a%00b&state=$S" },
        { 400, "/callback?code=a%0d%0ab&state=$S" },
        { 400, "/callback" },
        { 404, "/callback/?code=c&state=$S" },
        { 404, "/callbacks?code=c&state=$S" },
        { 404, "/Callback?code=c&state=$S" },
        { 404, "/%63allback?code=c&state=$S" },
        { 404, "/favicon.ico" },
    };
    SbLoopbackResult res;
    int before = atomic_load(&g_notified);
    SbLoopback *lb = sb_loopback_start(0u, on_done, &g_notified);
    CHECK(lb != NULL);
    SbLoopbackParams p = sb_loopback_params(lb);
    for (size_t i = 0u; i < sizeof(kBad) / sizeof(kBad[0]); i++) {
        int got = get(&p, kBad[i].target);
        if (got != kBad[i].status) fprintf(stderr, "%s: got %d\n", kBad[i].target, got);
        CHECK(got == kBad[i].status);
        CHECK(sb_loopback_poll(lb, &res) == SB_LOOPBACK_PENDING);
    }
    CHECK(send_raw(p.port, "POST /callback HTTP/1.1\r\n\r\n") == 405);
    CHECK(send_raw(p.port, "nonsense\r\n\r\n") == 400);
    CHECK(sb_loopback_poll(lb, &res) == SB_LOOPBACK_PENDING && atomic_load(&g_notified) == before);

    CHECK(get(&p, "/callback?code=syn%2Fthetic+1&state=$S&iss=http%3A%2F%2F127.0.0.1%3A3773&extra=%C3%A9") == 200);
    CHECK(wait_done(lb, &res, 2000) == SB_LOOPBACK_CODE);
    CHECK(strcmp(res.code, "syn/thetic 1") == 0);
    CHECK(strcmp(res.iss, "http://127.0.0.1:3773") == 0 && res.error[0] == '\0');
    CHECK(get(&p, "/callback?code=again&state=$S") == -1); // One shot: nothing listens any more.
    CHECK(sb_loopback_poll(lb, &res) == SB_LOOPBACK_CODE && strcmp(res.code, "syn/thetic 1") == 0);
    sb_loopback_close(lb);
    lb = NULL;
    CHECK(atomic_load(&g_notified) == before + 1);
    printf("PASS test_rejects_then_accepts_once\n");
done:
    sb_loopback_close(lb);
}

static void test_access_denied(void) {
    SbLoopbackResult res;
    SbLoopback *lb = sb_loopback_start(0u, NULL, NULL);
    CHECK(lb != NULL);
    SbLoopbackParams p = sb_loopback_params(lb);
    CHECK(get(&p, "/callback?error=access_denied&error_description=No+thanks&state=$S") == 200);
    CHECK(wait_done(lb, &res, 2000) == SB_LOOPBACK_OAUTH_ERROR);
    CHECK(strcmp(res.error, "access_denied") == 0 && res.code[0] == '\0');
    printf("PASS test_access_denied\n");
done:
    sb_loopback_close(lb);
}

// Browsers open spare connections and may split a request, and neither may block the callback.
static void test_idle_and_split_connections(void) {
    int idle[12];
    for (int i = 0; i < 12; i++) idle[i] = -1;
    int fd = -1;
    SbLoopbackResult res;
    SbLoopback *lb = sb_loopback_start(0u, NULL, NULL);
    CHECK(lb != NULL);
    SbLoopbackParams p = sb_loopback_params(lb);
    for (int i = 0; i < 12; i++) {
        idle[i] = dial(INADDR_LOOPBACK, p.port);
        CHECK(idle[i] >= 0);
    }
    fd = dial(INADDR_LOOPBACK, p.port);
    CHECK(fd >= 0);
    char req[256];
    int n = snprintf(req, sizeof(req), "GET /callback?code=split&state=%s HTTP/1.1\r\n\r\n", p.state);
    for (int i = 0; i < n; i += 20) {
        CHECK(send(fd, req + i, (size_t)(n - i < 20 ? n - i : 20), MSG_NOSIGNAL) > 0);
        (void)poll(NULL, 0, 2);
    }
    CHECK(wait_done(lb, &res, 2000) == SB_LOOPBACK_CODE && strcmp(res.code, "split") == 0);
    printf("PASS test_idle_and_split_connections\n");
done:
    for (int i = 0; i < 12; i++) if (idle[i] >= 0) close(idle[i]);
    if (fd >= 0) close(fd);
    sb_loopback_close(lb);
}

// A slow request keeps its slot while other connections come and go.
static void test_free_slots_are_used_first(void) {
    SbLoopbackResult res;
    int fd = -1;
    SbLoopback *lb = sb_loopback_start(0u, NULL, NULL);
    CHECK(lb != NULL);
    SbLoopbackParams p = sb_loopback_params(lb);
    fd = dial(INADDR_LOOPBACK, p.port);
    CHECK(fd >= 0 && send(fd, "GET /callback?code=slow&state=", 30, MSG_NOSIGNAL) == 30);
    for (int i = 0; i < 20; i++) CHECK(get(&p, "/favicon.ico") == 404);
    char rest[64];
    int n = snprintf(rest, sizeof(rest), "%s HTTP/1.1\r\n\r\n", p.state);
    CHECK(send(fd, rest, (size_t)n, MSG_NOSIGNAL) == n);
    CHECK(wait_done(lb, &res, 2000) == SB_LOOPBACK_CODE && strcmp(res.code, "slow") == 0);
    printf("PASS test_free_slots_are_used_first\n");
done:
    if (fd >= 0) close(fd);
    sb_loopback_close(lb);
}

// A callback handled after the deadline is refused, even when the worker was only running late.
static void check_late_worker(atomic_int *stall_ms) {
    SbLoopbackResult res;
    int fd = -1;
    SbLoopback *lb = sb_loopback_start(300u, NULL, NULL);
    CHECK(lb != NULL);
    SbLoopbackParams p = sb_loopback_params(lb);
    fd = dial(INADDR_LOOPBACK, p.port);
    CHECK(fd >= 0);
    (void)poll(NULL, 0, 50); // Let the worker accept first.
    atomic_store(stall_ms, 600);
    CHECK(send(fd, "GET /callback?code=late&state=", 30, MSG_NOSIGNAL) == 30);
    (void)poll(NULL, 0, 350); // The rest arrives after the deadline, while the worker is held back.
    char rest[64];
    int n = snprintf(rest, sizeof(rest), "%s HTTP/1.1\r\n\r\n", p.state);
    CHECK(send(fd, rest, (size_t)n, MSG_NOSIGNAL) == n);
    CHECK(wait_done(lb, &res, 3000) == SB_LOOPBACK_TIMEOUT);
    CHECK(res.code[0] == '\0');
done:
    atomic_store(stall_ms, 0);
    if (fd >= 0) close(fd);
    sb_loopback_close(lb);
}

static void test_late_worker_keeps_deadline(void) {
    int before = g_failures;
    check_late_worker(&g_stall_after_poll_ms);
    check_late_worker(&g_stall_before_recv_ms);
    if (g_failures == before) printf("PASS test_late_worker_keeps_deadline\n");
}

static void test_deadline_and_cancel(void) {
    SbLoopbackResult res;
    int before = atomic_load(&g_notified), fd = -1;
    uint64_t t0 = os_lin_mono_ns();
    SbLoopback *lb = sb_loopback_start(150u, on_done, &g_notified);
    CHECK(lb != NULL);
    uint16_t port = sb_loopback_params(lb).port;
    fd = dial(INADDR_LOOPBACK, port); // A half-open request cannot extend the deadline.
    CHECK(fd >= 0 && send(fd, "GET /callb", 10, MSG_NOSIGNAL) == 10);
    CHECK(wait_done(lb, &res, 3000) == SB_LOOPBACK_TIMEOUT);
    uint64_t took_ms = (os_lin_mono_ns() - t0) / 1000000uLL;
    CHECK(took_ms >= 150uLL && took_ms < 2000uLL);
    CHECK(dial(INADDR_LOOPBACK, port) == -1);
    sb_loopback_close(lb);
    lb = NULL;
    CHECK(atomic_load(&g_notified) == before + 1);
    close(fd);

    lb = sb_loopback_start(0u, on_done, &g_notified);
    CHECK(lb != NULL);
    port = sb_loopback_params(lb).port;
    fd = dial(INADDR_LOOPBACK, port);
    CHECK(fd >= 0 && sb_loopback_poll(lb, &res) == SB_LOOPBACK_PENDING);
    t0 = os_lin_mono_ns();
    sb_loopback_close(lb);
    lb = NULL;
    CHECK(os_lin_mono_ns() - t0 < 1000000000uLL);
    CHECK(dial(INADDR_LOOPBACK, port) == -1);
    CHECK(atomic_load(&g_notified) == before + 1); // Cancel is silent.
    printf("PASS test_deadline_and_cancel\n");
done:
    if (fd >= 0) close(fd);
    sb_loopback_close(lb);
}

static void test_redact_url(void) {
    static const char *const kCases[][2] = {
        { "http://127.0.0.1:3773/oauth/mcp/authorize?code=c1&state=s1", "http://127.0.0.1:3773/oauth/mcp/authorize?[redacted]" },
        { "https://example.com/threads/env-1/thread-1", "https://example.com/threads/[redacted]" },
        { "https://example.com/a/Threads/env-1/thread-1?x=1#y", "https://example.com/a/Threads/[redacted]" },
        { "https://example.com/cb#access_token=t1", "https://example.com/cb#[redacted]" },
        { "https://example.com/cb?next=/threads/env-1", "https://example.com/cb?[redacted]" },
        { "https://example.com/docs/page", "https://example.com/docs/page" },
        { "https://example.com/threads", "https://example.com/threads" },
        { "", "" },
    };
    char out[256], small[24];
    for (size_t i = 0u; i < sizeof(kCases) / sizeof(kCases[0]); i++) {
        os_lin_redact_url(kCases[i][0], out, sizeof(out));
        if (strcmp(out, kCases[i][1]) != 0) fprintf(stderr, "%s: got %s\n", kCases[i][0], out);
        CHECK(strcmp(out, kCases[i][1]) == 0);
    }
    os_lin_redact_url("https://example.com/long/path?code=c1", small, sizeof(small));
    CHECK(strcmp(small, "https://example.com/lon") == 0);
    printf("PASS test_redact_url\n");
done:;
}

// Run the real openers and a whole callback with debug logging on, then search everything logged.
static void test_nothing_secret_is_logged(void) {
    char dir[] = "/tmp/sb-oauth-loopback.XXXXXX", opener[64] = "", log[4096] = "";
    FILE *cap = tmpfile();
    int saved_out = dup(STDOUT_FILENO), saved_err = dup(STDERR_FILENO);
    SbLoopback *lb = NULL;
    char *old_path = getenv("PATH") ? strdup(getenv("PATH")) : NULL;
    CHECK(cap && saved_out >= 0 && saved_err >= 0 && old_path && mkdtemp(dir));
    snprintf(opener, sizeof(opener), "%s/xdg-open", dir);
    FILE *f = fopen(opener, "w");
    CHECK(f != NULL);
    fputs("#!/bin/sh\nexit 0\n", f);
    fclose(f);
    CHECK(chmod(opener, 0700) == 0);
    setenv("PATH", dir, 1);
    setenv("SWITCHBLADE_DEBUG", "1", 1);

    fflush(stdout);
    dup2(fileno(cap), STDOUT_FILENO);
    dup2(fileno(cap), STDERR_FILENO);
    static const char kAuth[] = "http://127.0.0.1:3773/oauth/mcp/authorize?code=secret-code&state=secret-state";
    static const char kThread[] = "https://example.com/threads/secret-env/secret-thread";
    (void)switchblade_mac_open_url((const uint8_t *)kAuth, sizeof(kAuth) - 1u);
    (void)switchblade_mac_open_url((const uint8_t *)kThread, sizeof(kThread) - 1u);
    (void)switchblade_mac_open_app_url((const uint8_t *)kAuth, sizeof(kAuth) - 1u);
    lb = sb_loopback_start(0u, NULL, NULL);
    SbLoopbackParams p = { 0 };
    bool leaked = false, finished = false;
    if (lb) {
        SbLoopbackResult res;
        p = sb_loopback_params(lb);
        (void)get(&p, "/callback?code=secret-code&state=wrong");
        (void)get(&p, "/callback?code=secret-code&state=$S");
        finished = wait_done(lb, &res, 2000) == SB_LOOPBACK_CODE;
    }
    fflush(stdout);
    dup2(saved_out, STDOUT_FILENO);
    dup2(saved_err, STDERR_FILENO);

    rewind(cap);
    size_t n = fread(log, 1u, sizeof(log) - 1u, cap);
    log[n] = '\0';
    CHECK(finished);
    CHECK(strstr(log, "open_url: http://127.0.0.1:3773/oauth/mcp/authorize?[redacted]\n") != NULL);
    CHECK(strstr(log, "open_url: https://example.com/threads/[redacted]\n") != NULL);
    leaked = strstr(log, "secret-") || strstr(log, p.state) || strstr(log, p.verifier);
    CHECK(!leaked);
    printf("PASS test_nothing_secret_is_logged\n");
done:
    sb_loopback_close(lb);
    unsetenv("SWITCHBLADE_DEBUG");
    if (old_path) setenv("PATH", old_path, 1);
    free(old_path);
    if (opener[0]) unlink(opener);
    rmdir(dir);
    if (cap) fclose(cap);
    if (saved_out >= 0) close(saved_out);
    if (saved_err >= 0) close(saved_err);
}

int main(void) {
    int fds = count_entries("/proc/self/fd"), threads = count_entries("/proc/self/task");
    test_pkce_vector();
    test_params();
    test_rejects_then_accepts_once();
    test_access_denied();
    test_idle_and_split_connections();
    test_free_slots_are_used_first();
    test_late_worker_keeps_deadline();
    test_deadline_and_cancel();
    test_redact_url();
    test_nothing_secret_is_logged();

    // The kernel may list a joined thread for a moment longer, so give the counts time to settle.
    int fds_after = 0, threads_after = 0;
    for (int i = 0; i < 200; i++) {
        fds_after = count_entries("/proc/self/fd");
        threads_after = count_entries("/proc/self/task");
        if (fds_after == fds && threads_after == threads) break;
        (void)poll(NULL, 0, 5);
    }
    if (fds_after != fds || threads_after != threads) {
        fprintf(stderr, "FAIL leak: fds %d -> %d, threads %d -> %d\n", fds, fds_after, threads, threads_after);
        g_failures++;
    }
    if (g_failures > 0) fprintf(stderr, "oauth_loopback_linux_test: %d failed\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
