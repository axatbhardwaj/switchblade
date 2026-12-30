// Linux HTTP policy tests for loopback MCP servers: Mcp-Session-Id capture, NO_PROXY, and NO_REDIRECT.
// Drives the real curl worker against in-process 127.0.0.1 servers (no display or internet required).
//
// Build and run:
//   clang -std=c11 -O2 -Wall -Wextra -Werror \
//     -Ilibs/gui2/linux -Ilibs/ui/mac -Ilibs/switchblade_host/mac \
//     tests/http_loopback_linux_test.c libs/gui2/linux/os_linux.c \
//     libs/gui2/linux/os_linux_http.c libs/gui2/linux/os_linux_http_curl.c \
//     libs/gui2/linux/os_linux_http_parse.c \
//     -lpthread -o .build/http_loopback_linux_test && .build/http_loopback_linux_test
#define _GNU_SOURCE
#include "os_linux_http.h"
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

uint64_t switchblade_mac_http_send(uint64_t host, uint64_t req_id, const uint8_t *spec, uint64_t spec_len,
                                   const uint8_t *body, uint64_t body_len);
uint64_t switchblade_mac_http_drain(uint64_t host, uint8_t *buf, uint64_t cap);

static int g_failures = 0;

// Record the failure and leave the current test so later tests still report.
#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
        g_failures++; \
        goto done; \
    } \
} while (0)

// Link stubs for unrelated shell, clipboard, and image modules.
bool gui2_linux_shell_is_headless(uint64_t host) { (void)host; return false; }
uint64_t gui2_linux_shell_set_panel_height(uint64_t host, uint64_t h_pt, bool sync_tx) {
    (void)host; (void)h_pt; (void)sync_tx; return 1uLL;
}
void gui2_linux_shell_post_menu(uint64_t host, int32_t menu_id, int32_t val) {
    (void)host; (void)menu_id; (void)val;
}
uint64_t switchblade_mac_ax_paste_back(uint64_t h, const uint8_t *b, uint64_t l, uint64_t cb) {
    (void)h; (void)b; (void)l; (void)cb; return 0u;
}
bool sb_linux_image_encode_png(const uint8_t *d, size_t n, uint64_t w, uint64_t h, uint8_t **o, size_t *on) {
    (void)d; (void)n; (void)w; (void)h; (void)o; (void)on; return false;
}

// ---- Loopback server that answers every request with one canned response ----
typedef struct {
    int             lfd;
    uint16_t        port;
    pthread_t       thread;
    atomic_bool     stop;
    atomic_int      hits;
    char            resp[1024];
    pthread_mutex_t mu;        // guards req
    char            req[4096]; // last request head
} Server;

static void *server_main(void *arg) {
    Server *s = (Server *)arg;
    while (!atomic_load(&s->stop)) {
        struct pollfd p = { .fd = s->lfd, .events = POLLIN };
        if (poll(&p, 1, 20) <= 0) continue;
        int fd = accept(s->lfd, NULL, NULL);
        if (fd < 0) continue;
        char req[sizeof(s->req)] = { 0 };
        size_t len = 0u;
        while (len + 1u < sizeof(req) && !strstr(req, "\r\n\r\n")) {
            ssize_t r = read(fd, req + len, sizeof(req) - 1u - len);
            if (r <= 0) break;
            len += (size_t)r;
        }
        pthread_mutex_lock(&s->mu);
        memcpy(s->req, req, sizeof(req));
        pthread_mutex_unlock(&s->mu);
        atomic_fetch_add(&s->hits, 1);
        (void)!write(fd, s->resp, strlen(s->resp));
        close(fd);
    }
    return NULL;
}

static void server_start(Server *s, const char *resp) {
    memset(s, 0, sizeof(*s));
    pthread_mutex_init(&s->mu, NULL);
    snprintf(s->resp, sizeof(s->resp), "%s", resp);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t sl = sizeof(sa);
    s->lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s->lfd < 0 || bind(s->lfd, (struct sockaddr *)&sa, sl) != 0 || listen(s->lfd, 8) != 0 ||
        getsockname(s->lfd, (struct sockaddr *)&sa, &sl) != 0 ||
        pthread_create(&s->thread, NULL, server_main, s) != 0) {
        perror("server_start");
        exit(1);
    }
    s->port = ntohs(sa.sin_port);
}

static bool server_saw(Server *s, const char *text) {
    pthread_mutex_lock(&s->mu);
    bool seen = strcasestr(s->req, text) != NULL;
    pthread_mutex_unlock(&s->mu);
    return seen;
}

static void server_stop(Server *s) {
    atomic_store(&s->stop, true);
    pthread_join(s->thread, NULL);
    close(s->lfd);
}

// ---- One request through switchblade_mac_http_send / _drain ----
typedef struct {
    bool     accepted;
    uint8_t  first_kind;  // 'R', 'H' or 'E'
    uint8_t  last_kind;   // 'R', 'D' or 'E'
    uint16_t status;
    char     meta[4096];  // meta of the first frame
} Reply;

static Reply request(uint64_t flags, uint16_t port, const char *headers) {
    static uint64_t next_id = 0uLL;
    static uint8_t frame[65536];
    Reply rep = { 0 };
    char spec[1024];
    int n = snprintf(spec, sizeof(spec), "GET\thttp://127.0.0.1:%u/mcp\t%llu\t5000\t0\n%s",
                     (unsigned)port, (unsigned long long)flags, headers);
    rep.accepted = switchblade_mac_http_send(1uLL, ++next_id, (const uint8_t *)spec, (uint64_t)n, NULL, 0uLL) == 1uLL;
    if (!rep.accepted) return rep;
    uint64_t give_up = os_lin_mono_ns() + 8000000000uLL;
    while (os_lin_mono_ns() < give_up) {
        uint64_t got = switchblade_mac_http_drain(1uLL, frame, sizeof(frame));
        if (got == 0uLL) {
            (void)poll(NULL, 0, 5);
            continue;
        }
        rep.last_kind = frame[0];
        if (rep.first_kind == 0u) {
            uint32_t ml = 0u;
            memcpy(&ml, frame + 12, sizeof(ml));
            rep.first_kind = frame[0];
            rep.status = (uint16_t)(frame[2] | (frame[3] << 8));
            if (ml < sizeof(rep.meta)) memcpy(rep.meta, frame + 20, ml);
        }
        if (frame[0] == 'R' || frame[0] == 'D' || frame[0] == 'E') break;
    }
    return rep;
}

static bool parse_session(const char *block, size_t len, SbHttpJob *j, char *meta, size_t cap) {
    SbHttpHdrInfo info;
    if (!sb_http_parse_hdr_block((const uint8_t *)block, len, j, &info)) return false;
    (void)sb_http_format_meta(meta, cap, j->resp_location, j->resp_ctype, j->resp_etag, NULL, j->resp_session);
    return true;
}

static void test_session_id_sanitized(void) {
    SbHttpJob *j = (SbHttpJob *)calloc(1u, sizeof(*j));
    char meta[1024], block[512];
    CHECK(j != NULL);

    // Bare CR, NUL, DEL and other controls are removed, and a LF can never add a meta key.
    static const char kDirty[] = "HTTP/1.1 200 OK\r\nMCP-SESSION-ID: \t ab\rc\0d\x01\x7f" "e \r\n\npeers=injected";
    CHECK(parse_session(kDirty, sizeof(kDirty) - 1u, j, meta, sizeof(meta)));
    CHECK(strcmp(meta, "mcp-session-id=abcde\n") == 0);

    // A later header block (after 100 Continue or a redirect) never inherits the earlier id.
    static const char kNone[] = "HTTP/1.1 200 OK\r\nX-Mcp-Session-Id: other";
    CHECK(parse_session(kNone, sizeof(kNone) - 1u, j, meta, sizeof(meta)));
    CHECK(meta[0] == '\0');

    // 256 bytes fit. A longer id is dropped, because a shortened one names a different session.
    char id[258];
    memset(id, 's', sizeof(id));
    int n = snprintf(block, sizeof(block), "HTTP/1.1 200 OK\r\nmcp-session-id: %.256s", id);
    CHECK(parse_session(block, (size_t)n, j, meta, sizeof(meta)));
    CHECK(strlen(meta) == strlen("mcp-session-id=\n") + 256u);
    n = snprintf(block, sizeof(block), "HTTP/1.1 200 OK\r\nmcp-session-id: %.257s", id);
    CHECK(parse_session(block, (size_t)n, j, meta, sizeof(meta)));
    CHECK(meta[0] == '\0');
    printf("PASS test_session_id_sanitized\n");
done:
    free(j);
}

static void test_session_id_delivered(void) {
    Server s;
    server_start(&s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nmCp-SeSsIoN-iD: synthetic-session\r\n"
                     "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
    Reply r = request(0uLL, s.port, "");
    CHECK(r.accepted && r.first_kind == 'R' && r.status == 200u);
    CHECK(strcmp(r.meta, "content-type=application/json\nmcp-session-id=synthetic-session\n") == 0);

    r = request(SWITCHBLADE_HTTP_STREAM, s.port, "");
    CHECK(r.accepted && r.first_kind == 'H' && r.last_kind == 'D' && r.status == 200u);
    CHECK(strcmp(r.meta, "content-type=application/json\nmcp-session-id=synthetic-session\n") == 0);
    printf("PASS test_session_id_delivered\n");
done:
    server_stop(&s);
}

static void test_no_proxy(void) {
    Server origin, proxy;
    server_start(&origin, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    server_start(&proxy, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    char url[64];
    snprintf(url, sizeof(url), "http://127.0.0.1:%u", (unsigned)proxy.port);
    setenv("http_proxy", url, 1);
    setenv("all_proxy", url, 1);

    // Control: the ambient proxy really does intercept a request without the flag.
    Reply r = request(0uLL, origin.port, "");
    CHECK(r.accepted && r.status == 502u);
    CHECK(atomic_load(&proxy.hits) == 1 && atomic_load(&origin.hits) == 0);

    r = request(SWITCHBLADE_HTTP_NO_PROXY, origin.port, "Authorization: Bearer synthetic-token\n");
    CHECK(r.accepted);
    CHECK(r.status == 200u);
    CHECK(atomic_load(&proxy.hits) == 1 && atomic_load(&origin.hits) == 1);
    CHECK(server_saw(&origin, "Authorization: Bearer synthetic-token\r\n"));

    r = request(SWITCHBLADE_HTTP_NO_PROXY | SWITCHBLADE_HTTP_STREAM, origin.port, "");
    CHECK(r.accepted && r.first_kind == 'H' && r.status == 200u);
    CHECK(atomic_load(&proxy.hits) == 1 && atomic_load(&origin.hits) == 2);

    CHECK(!request(64uLL, origin.port, "").accepted); // Unknown flags are still refused.
    printf("PASS test_no_proxy\n");
done:
    unsetenv("http_proxy");
    unsetenv("all_proxy");
    server_stop(&origin);
    server_stop(&proxy);
}

static void test_no_redirect(void) {
    Server origin, target;
    server_start(&target, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
    char resp[256], want[128];
    snprintf(resp, sizeof(resp), "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:%u/steal\r\n"
             "Content-Length: 0\r\nConnection: close\r\n\r\n", (unsigned)target.port);
    snprintf(want, sizeof(want), "location=http://127.0.0.1:%u/steal\n", (unsigned)target.port);
    server_start(&origin, resp);

    const uint64_t policy = SWITCHBLADE_HTTP_NO_REDIRECT | SWITCHBLADE_HTTP_NO_PROXY;
    const uint64_t modes[2] = { policy, policy | SWITCHBLADE_HTTP_STREAM };
    for (int i = 0; i < 2; i++) {
        Reply r = request(modes[i], origin.port, "Authorization: Bearer synthetic-token\n");
        CHECK(r.accepted);
        CHECK(r.status == 302u && strcmp(r.meta, want) == 0);
        CHECK(server_saw(&origin, "Authorization: Bearer synthetic-token\r\n"));
        CHECK(atomic_load(&target.hits) == 0);
    }

    // Control: without the flag the target is reached, but never with the credential.
    Reply r = request(SWITCHBLADE_HTTP_NO_PROXY, origin.port, "Authorization: Bearer synthetic-token\n");
    CHECK(r.accepted && r.status == 200u && atomic_load(&target.hits) == 1);
    CHECK(!server_saw(&target, "authorization"));
    printf("PASS test_no_redirect\n");
done:
    server_stop(&origin);
    server_stop(&target);
}

int main(void) {
    static const char *const kProxyVars[] = { "http_proxy", "https_proxy", "HTTPS_PROXY", "all_proxy",
                                              "ALL_PROXY", "no_proxy", "NO_PROXY" };
    for (size_t i = 0u; i < sizeof(kProxyVars) / sizeof(kProxyVars[0]); i++) unsetenv(kProxyVars[i]);
    test_session_id_sanitized();
    test_session_id_delivered();
    test_no_proxy();
    test_no_redirect();
    if (g_failures > 0) fprintf(stderr, "http_loopback_linux_test: %d failed\n", g_failures);
    return g_failures > 0 ? 1 : 0;
}
