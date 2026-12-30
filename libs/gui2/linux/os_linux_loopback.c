// One-shot OAuth loopback callback listener and PKCE S256 values for Linux.
#define _GNU_SOURCE
#include "os_linux_loopback.h"
#include "os_linux_updater_internal.h"
#include <netinet/in.h>
#include <sys/eventfd.h>
#include <sys/random.h>
#include <sys/socket.h>

#define LOOPBACK_CLIENTS 8u
#define LOOPBACK_HEAD    8192u

typedef struct {
    int      fd;
    uint64_t seq; // accept order
    size_t   len;
    char     buf[LOOPBACK_HEAD + 1u];
} LoopbackClient;

struct SbLoopback {
    pthread_t        thread;
    pthread_mutex_t  mu;     // guards result
    SbLoopbackResult result;
    int              listen_fd;
    int              cancel_fd;
    uint64_t         deadline_ns;
    void           (*notify)(void *ctx);
    void            *notify_ctx;
    uint16_t         port;
    char             verifier[44];
    char             challenge[44];
    char             state[33];
    LoopbackClient   clients[LOOPBACK_CLIENTS]; // worker thread only
    uint64_t         next_seq;
};

// ---- PKCE values ----
static void loopback_base64url(const uint8_t *in, size_t len, char *out) {
    static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    uint32_t acc = 0u;
    int bits = 0;
    for (size_t i = 0u; i < len; i++) {
        acc = (acc << 8) | in[i];
        for (bits += 8; bits >= 6; bits -= 6) *out++ = kAlphabet[(acc >> (bits - 6)) & 0x3fu];
    }
    if (bits > 0) *out++ = kAlphabet[(acc << (6 - bits)) & 0x3fu];
    *out = '\0';
}

static bool loopback_random(char *out, size_t bytes) {
    uint8_t raw[32];
    ssize_t r;
    do {
        r = getrandom(raw, bytes, 0u);
    } while (r < 0 && errno == EINTR);
    bool ok = r == (ssize_t)bytes;
    if (ok) loopback_base64url(raw, bytes, out);
    explicit_bzero(raw, sizeof(raw));
    return ok;
}

static int loopback_hex(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

void sb_loopback_challenge(const char *verifier, char out[44]) {
    LinuxSha256Ctx sha;
    char hex[65];
    uint8_t digest[32];
    sb_upd_sha256_init(&sha);
    sb_upd_sha256_update(&sha, (const uint8_t *)verifier, strlen(verifier));
    sb_upd_sha256_final_hex(&sha, hex);
    for (size_t i = 0u; i < sizeof(digest); i++) {
        digest[i] = (uint8_t)((loopback_hex(hex[i * 2u]) << 4) | loopback_hex(hex[i * 2u + 1u]));
    }
    loopback_base64url(digest, sizeof(digest), out);
    explicit_bzero(&sha, sizeof(sha));
}

// ---- Callback request parsing ----
// Form-decode a key or value in place. Refuses bad escapes and control characters.
static bool loopback_decode(char *s) {
    char *out = s;
    for (; *s; s++) {
        int c = (unsigned char)*s;
        if (c == '+') {
            c = ' ';
        } else if (c == '%') {
            int hi = loopback_hex(s[1]);
            int lo = hi >= 0 ? loopback_hex(s[2]) : -1;
            if (lo < 0) return false;
            c = (hi << 4) | lo;
            s += 2;
        }
        if (c < 0x20 || c == 0x7f) return false;
        *out++ = (char)c;
    }
    *out = '\0';
    return true;
}

static bool loopback_state_matches(const char *want, const char *got) {
    size_t len = strlen(want);
    if (strlen(got) != len) return false;
    volatile unsigned char diff = 0u;
    for (size_t i = 0u; i < len; i++) diff |= (unsigned char)(want[i] ^ got[i]);
    return diff == 0u;
}

// Parse the query into out. Known parameters must be single, non-empty printable ASCII that fits.
static bool loopback_parse_query(char *query, const char *want_state, SbLoopbackResult *out) {
    char state[64] = { 0 };
    struct { const char *name; char *dst; size_t cap; } fields[4] = {
        { "code", out->code, sizeof(out->code) },
        { "state", state, sizeof(state) },
        { "error", out->error, sizeof(out->error) },
        { "iss", out->iss, sizeof(out->iss) },
    };
    for (char *key = query, *next; key; key = next) {
        next = strchr(key, '&');
        if (next) *next++ = '\0';
        char *val = strchr(key, '=');
        if (val) *val++ = '\0';
        else val = key + strlen(key);
        if (!loopback_decode(key) || !loopback_decode(val)) return false;
        for (size_t i = 0u; i < 4u; i++) {
            if (strcmp(key, fields[i].name) != 0) continue;
            size_t len = strlen(val);
            if (fields[i].dst[0] || len == 0u || len >= fields[i].cap) return false;
            for (size_t c = 0u; c < len; c++) if ((unsigned char)val[c] > 0x7eu) return false;
            memcpy(fields[i].dst, val, len + 1u);
        }
    }
    if (!loopback_state_matches(want_state, state)) return false;
    if ((out->code[0] != '\0') == (out->error[0] != '\0')) return false;
    out->status = out->code[0] ? SB_LOOPBACK_CODE : SB_LOOPBACK_OAUTH_ERROR;
    return true;
}

// Returns the HTTP status to send. out leaves PENDING only for 200.
static int loopback_handle(char *head, const char *want_state, SbLoopbackResult *out) {
    char *target = strchr(head, ' ');
    char *version = target ? strchr(target + 1, ' ') : NULL;
    if (!version || strncmp(version, " HTTP/1.", 8) != 0) return 400;
    *target++ = '\0';
    *version = '\0';
    if (strcmp(head, "GET") != 0) return 405;
    char *query = strchr(target, '?');
    if (query) *query++ = '\0';
    if (strcmp(target, "/callback") != 0) return 404;
    if (query && loopback_parse_query(query, want_state, out)) return 200;
    explicit_bzero(out, sizeof(*out));
    return 400;
}

static void loopback_respond(int fd, int status, SbLoopbackStatus outcome) {
    const char *reason = status == 200 ? "OK" : status == 404 ? "Not Found" :
                         status == 405 ? "Method Not Allowed" : "Bad Request";
    const char *text = status != 200 ? "This is not a valid sign-in response." :
                       outcome == SB_LOOPBACK_CODE ? "Sign-in received. You can return to Switchblade." :
                       "Sign-in was not approved. You can return to Switchblade.";
    char resp[512];
    int n = snprintf(resp, sizeof(resp),
                     "HTTP/1.1 %d %s\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %zu\r\n"
                     "%sCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n%s",
                     status, reason, strlen(text), status == 405 ? "Allow: GET\r\n" : "", text);
    // A fresh socket always has room for this reply, so one non-blocking send is enough.
    if (n > 0) (void)!send(fd, resp, (size_t)n, MSG_NOSIGNAL | MSG_DONTWAIT);
}

// ---- Worker ----
static void loopback_drop_client(LoopbackClient *c) {
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
    explicit_bzero(c->buf, sizeof(c->buf));
    c->len = 0u;
}

// Take every waiting connection. When all slots are busy the oldest gives way, so idle browser
// connections cannot hold up the callback. Returns false when the listener is broken.
static bool loopback_accept(SbLoopback *lb) {
    for (;;) {
        int fd = accept4(lb->listen_fd, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED) continue;
            return errno == EAGAIN || errno == EWOULDBLOCK;
        }
        LoopbackClient *c = NULL;
        for (size_t i = 0u; i < LOOPBACK_CLIENTS && !c; i++) {
            if (lb->clients[i].fd < 0) c = &lb->clients[i];
        }
        if (!c) {
            c = &lb->clients[0];
            for (size_t i = 1u; i < LOOPBACK_CLIENTS; i++) {
                if (lb->clients[i].seq < c->seq) c = &lb->clients[i];
            }
            loopback_drop_client(c);
        }
        c->seq = lb->next_seq++;
        c->fd = fd;
    }
}

static void loopback_read_client(const SbLoopback *lb, LoopbackClient *c, SbLoopbackResult *out) {
    ssize_t r = recv(c->fd, c->buf + c->len, LOOPBACK_HEAD - c->len, 0);
    if (r < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) return;
    if (r > 0) {
        c->len += (size_t)r;
        c->buf[c->len] = '\0';
        bool complete = memmem(c->buf, c->len, "\r\n\r\n", 4u) != NULL;
        if (!complete && c->len < LOOPBACK_HEAD) return;
        char *eol = strstr(c->buf, "\r\n");
        int status = 400;
        if (complete && eol) {
            *eol = '\0';
            status = loopback_handle(c->buf, lb->state, out);
        }
        // Decide here, once the whole callback is in hand, so no delay on this thread can let a late one through.
        if (status == 200 && os_lin_mono_ns() >= lb->deadline_ns) {
            explicit_bzero(out, sizeof(*out));
            out->status = SB_LOOPBACK_TIMEOUT;
            status = 400;
        }
        loopback_respond(c->fd, status, out->status);
    }
    loopback_drop_client(c);
}

static void *loopback_worker(void *arg) {
    SbLoopback *lb = (SbLoopback *)arg;
    SbLoopbackResult res = { 0 };
    bool cancelled = false;
    while (res.status == SB_LOOPBACK_PENDING && !cancelled) {
        uint64_t now = os_lin_mono_ns();
        if (now >= lb->deadline_ns) {
            res.status = SB_LOOPBACK_TIMEOUT;
            break;
        }
        uint64_t left_ms = (lb->deadline_ns - now + 999999uLL) / 1000000uLL;
        struct pollfd pfds[2u + LOOPBACK_CLIENTS] = {
            { .fd = lb->cancel_fd, .events = POLLIN },
            { .fd = lb->listen_fd, .events = POLLIN },
        };
        for (size_t i = 0u; i < LOOPBACK_CLIENTS; i++) {
            pfds[2u + i] = (struct pollfd){ .fd = lb->clients[i].fd, .events = POLLIN };
        }
        int pr = poll(pfds, 2u + LOOPBACK_CLIENTS, left_ms > INT_MAX ? INT_MAX : (int)left_ms);
        if (pr < 0 && errno != EINTR) res.status = SB_LOOPBACK_FAILED;
        if (pr <= 0) continue;
        cancelled = pfds[0].revents != 0;
        for (size_t i = 0u; i < LOOPBACK_CLIENTS && !cancelled && res.status == SB_LOOPBACK_PENDING; i++) {
            if (pfds[2u + i].revents != 0) loopback_read_client(lb, &lb->clients[i], &res);
        }
        if (!cancelled && res.status == SB_LOOPBACK_PENDING && pfds[1].revents != 0 && !loopback_accept(lb)) {
            res.status = SB_LOOPBACK_FAILED;
        }
    }
    for (size_t i = 0u; i < LOOPBACK_CLIENTS; i++) loopback_drop_client(&lb->clients[i]);
    close(lb->listen_fd);
    if (!cancelled) {
        pthread_mutex_lock(&lb->mu);
        lb->result = res;
        pthread_mutex_unlock(&lb->mu);
        if (lb->notify) lb->notify(lb->notify_ctx);
    }
    explicit_bzero(&res, sizeof(res));
    return NULL;
}

// ---- Lifecycle ----
static int loopback_listen(uint16_t *port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    int on = 1;
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t sl = sizeof(sa);
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on)) != 0 ||
        bind(fd, (struct sockaddr *)&sa, sl) != 0 || listen(fd, 16) != 0 ||
        getsockname(fd, (struct sockaddr *)&sa, &sl) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

SbLoopback *sb_loopback_start(uint32_t timeout_ms, void (*notify)(void *ctx), void *ctx) {
    SbLoopback *lb = (SbLoopback *)calloc(1u, sizeof(*lb));
    if (!lb) return NULL;
    if (timeout_ms == 0u) timeout_ms = SB_LOOPBACK_DEF_TIMEOUT_MS;
    lb->deadline_ns = os_lin_mono_ns() + (uint64_t)timeout_ms * 1000000uLL;
    lb->notify = notify;
    lb->notify_ctx = ctx;
    for (size_t i = 0u; i < LOOPBACK_CLIENTS; i++) lb->clients[i].fd = -1;
    lb->listen_fd = loopback_listen(&lb->port);
    lb->cancel_fd = eventfd(0u, EFD_CLOEXEC | EFD_NONBLOCK);
    bool ok = lb->listen_fd >= 0 && lb->cancel_fd >= 0 &&
              loopback_random(lb->verifier, 32u) && loopback_random(lb->state, 24u);
    if (ok) {
        sb_loopback_challenge(lb->verifier, lb->challenge);
        (void)pthread_mutex_init(&lb->mu, NULL);
        ok = pthread_create(&lb->thread, NULL, loopback_worker, lb) == 0;
        if (!ok) (void)pthread_mutex_destroy(&lb->mu);
    }
    if (!ok) {
        if (lb->listen_fd >= 0) close(lb->listen_fd);
        if (lb->cancel_fd >= 0) close(lb->cancel_fd);
        explicit_bzero(lb, sizeof(*lb));
        free(lb);
        return NULL;
    }
    return lb;
}

SbLoopbackParams sb_loopback_params(const SbLoopback *lb) {
    return (SbLoopbackParams){
        .port = lb->port, .state = lb->state, .challenge = lb->challenge, .verifier = lb->verifier,
    };
}

SbLoopbackStatus sb_loopback_poll(SbLoopback *lb, SbLoopbackResult *out) {
    pthread_mutex_lock(&lb->mu);
    *out = lb->result;
    pthread_mutex_unlock(&lb->mu);
    return out->status;
}

void sb_loopback_close(SbLoopback *lb) {
    if (!lb) return;
    (void)eventfd_write(lb->cancel_fd, 1u);
    pthread_join(lb->thread, NULL);
    close(lb->cancel_fd);
    pthread_mutex_destroy(&lb->mu);
    explicit_bzero(lb, sizeof(*lb));
    free(lb);
}
