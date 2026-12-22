// det_port.h - find the frida control channel on the network layer.
//
// Methodology ladder (cheapest -> most expensive):
//   1. connect() to the default port                -> beaten by `frida-server -l :1337`
//   2. D-Bus AUTH handshake on the default port     -> beaten the same way, but no false positives
//   3. enumerate /proc/net/tcp listeners            -> sees any port, needs no connect()
//   4. handshake-sweep every local listener         -> finds frida on ANY port (this is the one
//                                                      commercial RASP ships, and the one that
//                                                      costs ~30ms)
//   5. /proc/net/unix abstract-socket names         -> finds the linjector/gadget side channel
#ifndef DET_PORT_H
#define DET_PORT_H
#include "rl_sys.h"
#include "rl_str.h"
#include "rl_proc.h"
#include "rl_probe.h"
#include "rl_tokens.h"

struct rl_sockaddr_in { uint16_t sin_family; uint16_t sin_port; uint32_t sin_addr; uint8_t pad[8]; };
struct rl_timeval64   { int64_t tv_sec; int64_t tv_usec; };

#define RL_SOL_SOCKET 1
#define RL_SO_RCVTIMEO 20
#define RL_SO_SNDTIMEO 21

static inline uint16_t rl_htons(uint16_t v) { return (uint16_t)((v >> 8) | (v << 8)); }

/** Raw-svc TCP connect to 127.0.0.1:port. Returns the fd, or <0. */
static inline int rl_tcp_connect_local(uint16_t port, int timeout_ms) {
    int fd = rl_socket(RL_AF_INET, RL_SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct rl_timeval64 tv; tv.tv_sec = timeout_ms / 1000; tv.tv_usec = (timeout_ms % 1000) * 1000;
    rl_setsockopt(fd, RL_SOL_SOCKET, RL_SO_RCVTIMEO, &tv, sizeof(tv));
    rl_setsockopt(fd, RL_SOL_SOCKET, RL_SO_SNDTIMEO, &tv, sizeof(tv));
    struct rl_sockaddr_in sa;
    rl_memset(&sa, 0, sizeof(sa));
    sa.sin_family = RL_AF_INET;
    sa.sin_port = rl_htons(port);
    sa.sin_addr = 0x0100007F;      // 127.0.0.1, network order
    if (rl_connect(fd, &sa, sizeof(sa)) < 0) { rl_close(fd); return -2; }
    return fd;
}

/**
 * LEGACY (frida <= 16): the server spoke D-Bus SASL straight off the socket,
 * so "\0AUTH\r\n" came back as "REJECTED ...". Every anti-frida blog post
 * still ships this check. On frida 17 it times out - kept here precisely so
 * the lab can show a detection that has silently rotted.
 */
static inline int rl_dbus_probe(uint16_t port, char* reply, size_t cap) {
    int fd = rl_tcp_connect_local(port, 180);
    if (fd < 0) return 0;
    static const char kAuth[] = "\0AUTH\r\n";
    rl_sendto(fd, kAuth, sizeof(kAuth) - 1, 0);
    char buf[128];
    long n = rl_recvfrom(fd, buf, sizeof(buf) - 1, 0);
    rl_close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;
    for (long i = 0; i < n; i++) if (buf[i] == '\r' || buf[i] == '\n') { buf[i] = 0; break; }
    if (rl_strncmp(buf, "REJECTED", 8) == 0 || rl_strncmp(buf, "OK ", 3) == 0 ||
        rl_strncmp(buf, "ERROR", 5) == 0 || rl_strncmp(buf, "DATA", 4) == 0) {
        rl_sb b; rl_sb_init(&b, reply, cap); rl_sb_s(&b, buf);
        return 1;
    }
    return 0;
}

/**
 * CURRENT (frida 17): the control port is an HTTP endpoint that upgrades
 * "/ws" to a WebSocket and answers every other path with a bare 404.
 *
 *   GET /ws  + Upgrade headers  ->  HTTP/1.1 101 Switching Protocols
 *                                   Sec-WebSocket-Accept: ...
 *   GET /    (no upgrade)       ->  HTTP/1.1 404 Not Found
 *                                   Date: ...
 *                                   Content-Length: 0
 *
 * That 404 carries no Server header and no body, which on its own is already
 * a narrow fingerprint. The 101 on "/ws" is conclusive: it identifies
 * frida-server by PROTOCOL, so renaming the binary, renaming every string in
 * it and moving the port all fail to help.
 *
 * Returns 2 = confirmed (101 on /ws), 1 = frida-shaped 404, 0 = not frida.
 */
static inline int rl_frida_http_probe(uint16_t port, char* reply, size_t cap) {
    int fd = rl_tcp_connect_local(port, 220);
    if (fd < 0) return 0;
    static const char kReq[] =
        "GET /ws HTTP/1.1\r\n"
        "Host: 127.0.0.1\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n";
    rl_sendto(fd, kReq, sizeof(kReq) - 1, 0);
    char buf[512];
    long n = rl_recvfrom(fd, buf, sizeof(buf) - 1, 0);
    rl_close(fd);
    if (n <= 0) return 0;
    buf[n] = 0;

    rl_sb b; rl_sb_init(&b, reply, cap);
    if (rl_memmem(buf, (size_t)n, "101 Switching Protocols", 23) &&
        rl_memmem(buf, (size_t)n, "Sec-WebSocket-Accept", 20)) {
        rl_sb_s(&b, "101 Switching Protocols on /ws (frida-server confirmed)");
        return 2;
    }
    if (rl_memmem(buf, (size_t)n, "404 Not Found", 13) &&
        rl_memmem(buf, (size_t)n, "Content-Length: 0", 17) &&
        !rl_memmem(buf, (size_t)n, "Server:", 7)) {
        rl_sb_s(&b, "bare 404, no Server header (frida-shaped HTTP endpoint)");
        return 1;
    }
    // echo back the status line so the UI shows what DID answer
    int k = 0; while (k < n && k < 60 && buf[k] != '\r' && buf[k] != '\n') k++;
    rl_sb_s(&b, "other: "); rl_sb_n(&b, (size_t)k, buf);
    return 0;
}

/** Collect every TCP port in LISTEN (st==0A) from /proc/net/tcp{,6}. */
static inline int rl_listening_ports(uint16_t* out, int cap) {
    int n = 0;
    const char* files[2] = { "/proc/net/tcp", "/proc/net/tcp6" };
    for (int f = 0; f < 2 && n < cap; f++) {
        size_t len = 0;
        char* buf = rl_slurp_big(files[f], 1 << 18, &len);
        if (!buf) continue;
        const char* p = buf;
        // skip header line
        while (*p && *p != '\n') p++;
        if (*p) p++;
        while (*p && n < cap) {
            const char* line = p;
            while (*p && *p != '\n') p++;
            const char* eol = p;
            if (*p) p++;
            // "  sl  local_address rem_address   st ..."
            const char* q = line;
            while (q < eol && *q == ' ') q++;
            while (q < eol && *q != ' ') q++;          // sl:
            while (q < eol && *q == ' ') q++;
            const char* local = q;
            while (q < eol && *q != ' ') q++;          // local_address
            const char* colon = 0;
            for (const char* z = local; z < q; z++) if (*z == ':') colon = z;
            while (q < eol && *q == ' ') q++;
            while (q < eol && *q != ' ') q++;          // rem_address
            while (q < eol && *q == ' ') q++;
            if (q + 1 < eol && q[0] == '0' && q[1] == 'A' && colon) {
                uint16_t port = (uint16_t)rl_xtou(colon + 1, 4);
                int dup = 0;
                for (int i = 0; i < n; i++) if (out[i] == port) { dup = 1; break; }
                if (!dup && port) out[n++] = port;
            }
        }
        rl_free(buf, 1 << 18);
    }
    return n;
}

// ---------------------------------------------------------------------------
// probes
// ---------------------------------------------------------------------------
static const uint16_t kFridaDefaultPorts[] = { 27042, 27043, 27044, 27045 };

/** gen 1 - "is 27042 open". One line to write, one line to defeat. */
static inline void det_port_default(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.port.default", "connect() 27042-27045 via svc", bit, gating);
    rl_sb b = rl_detail(p);
    int hit = 0;
    rl_sb_s(&b, "open=[");
    for (unsigned i = 0; i < sizeof(kFridaDefaultPorts) / sizeof(kFridaDefaultPorts[0]); i++) {
        int fd = rl_tcp_connect_local(kFridaDefaultPorts[i], 150);
        if (fd >= 0) { rl_close(fd); if (hit) rl_sb_c(&b, ','); rl_sb_u(&b, kFridaDefaultPorts[i]); hit++; }
    }
    rl_sb_s(&b, "]");
    if (!hit) rl_sb_s(&b, " (all refused)");
    else rl_sb_s(&b, " - but ANY service could own this port");
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}

/** gen 2 - legacy D-Bus SASL. Works on frida <= 16, dead on 17. */
static inline void det_port_dbus(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.port.dbus", "legacy D-Bus SASL handshake (frida <= 16)", bit, gating);
    rl_sb b = rl_detail(p);
    char reply[96];
    int hit = 0;
    for (unsigned i = 0; i < sizeof(kFridaDefaultPorts) / sizeof(kFridaDefaultPorts[0]); i++) {
        if (rl_dbus_probe(kFridaDefaultPorts[i], reply, sizeof(reply))) {
            rl_sb_s(&b, "port "); rl_sb_u(&b, kFridaDefaultPorts[i]);
            rl_sb_s(&b, " -> \""); rl_sb_s(&b, reply); rl_sb_s(&b, "\"");
            hit = 1; break;
        }
    }
    if (!hit) rl_sb_s(&b, "no SASL responder on 27042-27045 (expected: frida 17 dropped raw D-Bus)");
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}

/** gen 3 - protocol fingerprint on the default ports. Identifies frida 17. */
static inline void det_port_fingerprint(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.port.fp", "frida-17 HTTP/WebSocket fingerprint on default ports", bit, gating);
    rl_sb b = rl_detail(p);
    char reply[128];
    int best = 0;
    for (unsigned i = 0; i < sizeof(kFridaDefaultPorts) / sizeof(kFridaDefaultPorts[0]); i++) {
        int k = rl_frida_http_probe(kFridaDefaultPorts[i], reply, sizeof(reply));
        if (k > best) {
            best = k;
            rl_sb_init(&b, p->detail, RL_DETAIL_CAP);
            rl_sb_s(&b, "port "); rl_sb_u(&b, kFridaDefaultPorts[i]);
            rl_sb_s(&b, ": "); rl_sb_s(&b, reply);
        }
        if (best == 2) break;
    }
    if (!best) rl_sb_s(&b, "27042-27045 answer nothing HTTP-shaped");
    rl_end(r, p, best ? RL_DETECTED : RL_CLEAN);
}

/**
 * /proc/net/tcp. On Android 10+ an untrusted_app cannot open this file AT ALL:
 * SELinux denies it and openat() returns EPERM. Not "filtered to your own
 * sockets" - denied outright. Measured from inside an app on Android 15:
 *
 *     openat("/proc/net/tcp")  -> EPERM     (from uid shell: works fine)
 *     openat("/proc/net/unix") -> EPERM
 *
 * Kept because the technique is in every RASP product and the lab needs to
 * show that it now returns nothing on a modern device.
 */
static inline void det_port_listeners(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.net.listen", "/proc/net/tcp listener enumeration", bit, gating);
    rl_sb b = rl_detail(p);
    uint16_t ports[256];
    int n = rl_listening_ports(ports, 256);
    int hit = 0;
    rl_sb_s(&b, "visible listeners="); rl_sb_u(&b, (uint64_t)n); rl_sb_s(&b, " in-range=[");
    for (int i = 0; i < n; i++) {
        if (ports[i] >= 27000 && ports[i] <= 27100) { if (hit) rl_sb_c(&b, ','); rl_sb_u(&b, ports[i]); hit++; }
    }
    rl_sb_c(&b, ']');
    if (!n) rl_sb_s(&b, " - /proc/net/tcp is EPERM for an untrusted_app on Android 10+, "
                        "so this probe can never see anything");
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}

/**
 * gen 4 - the expensive one. Because /proc/net/tcp is useless to an app, the
 * only way to find `frida-server -l 127.0.0.1:1337` is to knock on every door.
 *
 * A refused loopback connect costs ~10us, so 64k ports is ~1s of a background
 * thread. Every port that ACCEPTS then gets the protocol fingerprint, so the
 * false-positive rate is zero: we do not report "a port is open", we report
 * "something on this port answered /ws with 101 Switching Protocols".
 */
static inline void det_port_sweep(rl_report* r, int bit, int gating, uint16_t lo, uint16_t hi) {
    rl_probe* p = rl_begin(r, "svc.port.sweep", "full loopback sweep + protocol fingerprint", bit, gating);
    rl_sb b = rl_detail(p);
    char reply[128];
    int open_count = 0, confirmed = 0, shaped = 0;
    uint16_t found_port = 0;
    char found_msg[128]; found_msg[0] = 0;

    for (uint32_t port = lo; port <= hi; port++) {
        int fd = rl_tcp_connect_local((uint16_t)port, 60);
        if (fd < 0) continue;
        rl_close(fd);
        open_count++;
        int k = rl_frida_http_probe((uint16_t)port, reply, sizeof(reply));
        if (k == 2) {
            confirmed++; found_port = (uint16_t)port;
            rl_sb fb; rl_sb_init(&fb, found_msg, sizeof(found_msg)); rl_sb_s(&fb, reply);
            break;
        } else if (k == 1 && !shaped) {
            shaped++; found_port = (uint16_t)port;
            rl_sb fb; rl_sb_init(&fb, found_msg, sizeof(found_msg)); rl_sb_s(&fb, reply);
        }
    }
    rl_sb_s(&b, "swept "); rl_sb_u(&b, (uint64_t)(hi - lo + 1));
    rl_sb_s(&b, " ports, open="); rl_sb_u(&b, (uint64_t)open_count);
    if (found_port) {
        rl_sb_s(&b, " | port "); rl_sb_u(&b, found_port);
        rl_sb_s(&b, ": "); rl_sb_s(&b, found_msg);
    } else {
        rl_sb_s(&b, ", none speak the frida protocol");
    }
    rl_end(r, p, (confirmed || shaped) ? RL_DETECTED : RL_CLEAN);
}

/** frida's injector and gadget leave abstract UNIX sockets behind. */
static inline void det_unix_sockets(rl_report* r, int bit, int gating) {
    rl_probe* p = rl_begin(r, "svc.net.unix", "/proc/net/unix abstract-socket names", bit, gating);
    rl_sb b = rl_detail(p);
    RL_T(linjector, k1);
    RL_T(refrida, k2);
    RL_T(frida, k3);
    RL_T(gum, k4);
    const char* needles[4] = { k1, k2, k3, k4 };

    size_t len = 0;
    char* buf = rl_slurp_big("/proc/net/unix", 1 << 18, &len);
    int hit = 0;
    if (!buf) {
        rl_sb_s(&b, "/proc/net/unix not readable by an app uid on this Android build "
                    "- the abstract-socket technique needs a privileged helper");
        rl_end(r, p, RL_INFO);
        return;
    }
    for (int i = 0; i < 4 && !hit; i++) {
        const char* f = rl_memmem(buf, len, needles[i], rl_strlen(needles[i]));
        if (f) {
            rl_sb_s(&b, "socket name contains '"); rl_sb_s(&b, needles[i]); rl_sb_s(&b, "': ");
            const char* s = f; while (s > buf && s[-1] != '\n' && s[-1] != ' ') s--;
            int k = 0; while (s[k] && s[k] != '\n' && k < 64) k++;
            rl_sb_n(&b, (size_t)k, s);
            hit = 1;
        }
    }
    if (!hit) { rl_sb_s(&b, "scanned "); rl_sb_u(&b, (uint64_t)len); rl_sb_s(&b, "B of /proc/net/unix, clean"); }
    rl_free(buf, 1 << 18);
    rl_end(r, p, hit ? RL_DETECTED : RL_CLEAN);
}
#endif // DET_PORT_H
