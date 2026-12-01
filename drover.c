/*
 * libdrover.so - Linux port of discord-drover (https://github.com/hdrover/discord-drover),
 * loaded into Discord with LD_PRELOAD.
 *
 * Configuration: drover.ini next to this .so, same format as drover's:
 *     [drover]
 *     proxy = http://user:password@127.0.0.1:8080    ; or socks5://host:port
 *     proxy =                                         ; empty = Direct mode (voice tweak only)
 *
 * What it does, hook for hook:
 *
 *  Voice (always on; drover's WSASendTo hook)
 *    When a new UDP socket sends its FIRST datagram and that datagram is 74 bytes (Discord's
 *    voice IP-discovery packet), first send drover-packet.bin (if present, re-read every time),
 *    then 0x00, then 0x01 to the same destination, wait 50 ms, then send the real packet.
 *    UDP is never proxied, as in drover: voice goes direct.
 *
 *  Proxy (when `proxy` is set)
 *    - Discord's main process gets --proxy-server=<protocol>://host:port added to its
 *      command line (drover's GetCommandLineW hook). Chromium then sends all of Discord's
 *      TCP traffic (chat, API, gateway, media) through the proxy.
 *    - http_proxy / https_proxy = http://[user:password@]host:port in every Discord process
 *      (drover's GetEnvironmentVariableW hook), for code that reads them instead.
 *    - HTTP proxy with a login: Chromium can't take proxy credentials on the command line, so
 *      in the first request written to a new connection to the proxy, the User-Agent header
 *      is overwritten in place (same length) with Proxy-Authorization + a filler header
 *      (drover's WSASend hook).
 *    - SOCKS5 proxy: an HTTP "CONNECT host:port" sent to the proxy (from code that used the
 *      http_proxy variable) is turned into a SOCKS5 handshake, and the SOCKS5 reply is turned
 *      back into "HTTP/1.1 200 Connection Established" (drover's send/recv hooks). Unlike
 *      drover, the reply is consumed whole and the HTTP answer served across reads of any
 *      size, so clients that read it byte by byte (curl) work too.
 *
 *  Staying loaded (drover's CreateProcessW hook copied itself into new Discord folders)
 *    Flatpak Discord starts through zypak, which unsets LD_PRELOAD in the main process. When a
 *    process with this library exec()s Discord's own binary (renderer, GPU, utilities), the
 *    library is added back to LD_PRELOAD. Load it into the main process with ZYPAK_LD_PRELOAD
 *    (Flatpak) or plain LD_PRELOAD (other installs).
 *
 * Environment:
 *   DROVER_INI      config path (default: drover.ini next to this .so)
 *   DROVER_PACKET   optional extra packet (default: drover-packet.bin next to this .so)
 *   DROVER_LOG      0 = off (default), 1 = log what it does, 2 = also log first UDP sends left alone
 *   DROVER_LOG_FILE log path (default: drover.log next to this .so). Never contains passwords.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define EXPORT __attribute__((visibility("default")))
#define DISCOVERY_LEN 74
#define MAX_TRACKED_FD 65536
#define MAX_PACKET 65507

/* Per-fd state, set by socket() and cleared by the first outgoing call. */
#define ST_UDP_FRESH 1   /* IPv4/IPv6 UDP socket, nothing sent yet */
#define ST_TCP_FRESH 2   /* IPv4/IPv6 TCP socket, nothing sent yet (only tracked when a proxy needs it) */
#define ST_SOCKS_REPLY 4 /* translated a CONNECT into SOCKS5: the SOCKS5 reply is still to be read */
#define ST_FAKE_REPLY 8  /* serving the HTTP answer that stands in for that SOCKS5 reply */
static unsigned char fdstate[MAX_TRACKED_FD];
static unsigned char fake_kind[MAX_TRACKED_FD]; /* 1 = 200 Connection Established, 2 = 502 */
static unsigned char fake_off[MAX_TRACKED_FD];  /* bytes of it already handed to the caller */

typedef int (*main_fn)(int, char **, char **);

static int (*real_socket)(int, int, int);
static ssize_t (*real_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
static int (*real_sendmmsg)(int, struct mmsghdr *, unsigned int, int);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static ssize_t (*real_read)(int, void *, size_t);
static ssize_t (*real_readv)(int, const struct iovec *, int);
static ssize_t (*real_recv)(int, void *, size_t, int);
static ssize_t (*real_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);
static ssize_t (*real_recvmsg)(int, struct msghdr *, int);
static int (*real_execve)(const char *, char *const[], char *const[]);
static int (*real_execvpe)(const char *, char *const[], char *const[]);
static int (*real_execv)(const char *, char *const[]);
static int (*real_execvp)(const char *, char *const[]);
static int (*real_libc_start_main)(main_fn, int, char **, void (*)(void), void (*)(void), void (*)(void), void *);

extern char **environ;

static char packet_path[4096];
static char log_path[4096];
static int log_level;

static char lib_path[4096];    /* absolute path of this .so */
static char self_exe[4096];    /* this process's executable, e.g. /app/discord/Discord */
static char preload_buf[8192]; /* "LD_PRELOAD=..." built at exec time (static: no malloc after fork) */

/* drover.ini `proxy`, parsed like drover's TProxyValue */
static struct {
    int specified, is_http, is_socks5, is_auth, port;
    char prot[32], login[256], password[256], host[256];
} proxy;
static int track_tcp;               /* a proxy feature needs to see first TCP writes */
static char chrome_proxy_arg[400];  /* --proxy-server=prot://host:port (never has the password) */
static char auth_header[800];       /* Proxy-Authorization: Basic ... */

static void resolve(void)
{
#define R(name) *(void **)&real_##name = dlsym(RTLD_NEXT, #name)
    R(socket); R(sendto); R(send); R(sendmsg); R(sendmmsg); R(write); R(writev);
    R(read); R(readv); R(recv); R(recvfrom); R(recvmsg);
    R(execve); R(execvpe); R(execv); R(execvp);
    *(void **)&real_libc_start_main = dlsym(RTLD_NEXT, "__libc_start_main");
#undef R
}

/* ------------------------------------------------------------------ logging */

static void drover_log(int level, const char *fmt, ...)
{
    if (log_level < level || !log_path[0])
        return;
    int lf = open(log_path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (lf < 0)
        return;
    char line[600], comm[64] = "?";
    int cf = open("/proc/self/comm", O_RDONLY | O_CLOEXEC);
    if (cf >= 0) {
        ssize_t n = real_read(cf, comm, sizeof comm - 1);
        comm[n > 0 ? n : 0] = '\0';
        comm[strcspn(comm, "\n")] = '\0';
        close(cf);
    }
    time_t now = time(NULL);
    struct tm tm;
    localtime_r(&now, &tm);
    size_t n = strftime(line, sizeof line, "%Y-%m-%d %H:%M:%S ", &tm);
    n += (size_t)snprintf(line + n, sizeof line - n, "[pid %d %s] ", (int)getpid(), comm);
    if (n < sizeof line) {
        va_list ap;
        va_start(ap, fmt);
        n += (size_t)vsnprintf(line + n, sizeof line - n, fmt, ap);
        va_end(ap);
    }
    if (n > sizeof line - 2)
        n = sizeof line - 2;
    line[n++] = '\n';
    real_write(lf, line, n);
    close(lf);
}

/* ------------------------------------------------------------------ config */

static void path_next_to_lib(char *out, size_t outlen, const char *name)
{
    out[0] = '\0';
    const char *slash = strrchr(lib_path, '/');
    if (slash)
        snprintf(out, outlen, "%.*s/%s", (int)(slash - lib_path), lib_path, name);
}

static void trim(char *s)
{
    char *p = s;
    while (*p && isspace((unsigned char)*p))
        p++;
    memmove(s, p, strlen(p) + 1);
    size_t n = strlen(s);
    while (n && isspace((unsigned char)s[n - 1]))
        s[--n] = '\0';
}

/* [protocol://][login:password@]host:port   (protocol defaults to http; https means http) */
static void parse_proxy(const char *value)
{
    char buf[1024], *rest, *hostport, *at, *colon;
    memset(&proxy, 0, sizeof proxy);
    snprintf(buf, sizeof buf, "%s", value);
    trim(buf);
    size_t n = strlen(buf);
    if (n >= 2 && buf[0] == '"' && buf[n - 1] == '"') {
        buf[n - 1] = '\0';
        memmove(buf, buf + 1, n - 1);
        trim(buf);
    }
    if (!buf[0])
        return;

    rest = buf;
    char *sep = strstr(buf, "://");
    if (sep) {
        *sep = '\0';
        for (char *c = buf; *c; c++)
            if (!isalnum((unsigned char)*c))
                return;
        snprintf(proxy.prot, sizeof proxy.prot, "%s", buf);
        for (char *c = proxy.prot; *c; c++)
            *c = (char)tolower((unsigned char)*c);
        rest = sep + 3;
    }

    hostport = rest;
    at = strrchr(rest, '@');
    if (at) {
        *at = '\0';
        hostport = at + 1;
        colon = strchr(rest, ':');
        if (!colon)
            return;
        *colon = '\0';
        snprintf(proxy.login, sizeof proxy.login, "%s", rest);
        snprintf(proxy.password, sizeof proxy.password, "%s", colon + 1);
        trim(proxy.login);
        trim(proxy.password);
    }

    colon = strrchr(hostport, ':');
    if (!colon || !colon[1])
        return;
    for (char *d = colon + 1; *d; d++)
        if (!isdigit((unsigned char)*d))
            return;
    *colon = '\0';
    snprintf(proxy.host, sizeof proxy.host, "%s", hostport);
    trim(proxy.host);
    proxy.port = atoi(colon + 1);
    if (!proxy.host[0] || proxy.port <= 0 || proxy.port > 65535)
        return;

    if (!proxy.prot[0] || strcmp(proxy.prot, "https") == 0)
        strcpy(proxy.prot, "http");
    proxy.is_http = strcmp(proxy.prot, "http") == 0;
    proxy.is_socks5 = strcmp(proxy.prot, "socks5") == 0;
    proxy.is_auth = proxy.login[0] && proxy.password[0];
    proxy.specified = 1;
}

static void load_ini(const char *path)
{
    char data[8192], *save = NULL;
    size_t n = 0;
    ssize_t r;
    int f = open(path, O_RDONLY | O_CLOEXEC);
    if (f < 0)
        return;
    while (n < sizeof data - 1 && (r = real_read(f, data + n, sizeof data - 1 - n)) > 0)
        n += (size_t)r;
    close(f);
    data[n] = '\0';

    int in_drover = 0;
    for (char *line = strtok_r(data, "\r\n", &save); line; line = strtok_r(NULL, "\r\n", &save)) {
        trim(line);
        if (!line[0] || line[0] == ';' || line[0] == '#')
            continue;
        if (line[0] == '[') {
            in_drover = strncasecmp(line, "[drover]", 8) == 0;
            continue;
        }
        char *eq = strchr(line, '=');
        if (!in_drover || !eq)
            continue;
        *eq = '\0';
        trim(line);
        if (strcasecmp(line, "proxy") == 0)
            parse_proxy(eq + 1);
    }
}

static void base64(const unsigned char *in, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = (unsigned)in[i] << 16 | (i + 1 < n ? (unsigned)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        out[o++] = t[v >> 18 & 63];
        out[o++] = t[v >> 12 & 63];
        out[o++] = i + 1 < n ? t[v >> 6 & 63] : '=';
        out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = '\0';
}

static void setup_proxy(void)
{
    if (!proxy.specified)
        return;
    snprintf(chrome_proxy_arg, sizeof chrome_proxy_arg, "--proxy-server=%s://%s:%d", proxy.prot, proxy.host, proxy.port);

    char env[800];
    if (proxy.is_auth)
        snprintf(env, sizeof env, "http://%s:%s@%s:%d", proxy.login, proxy.password, proxy.host, proxy.port);
    else
        snprintf(env, sizeof env, "http://%s:%d", proxy.host, proxy.port);
    setenv("http_proxy", env, 1);
    setenv("https_proxy", env, 1);
    setenv("HTTP_PROXY", env, 1);
    setenv("HTTPS_PROXY", env, 1);

    if (proxy.is_http && proxy.is_auth) {
        char cred[520], b64[700];
        int len = snprintf(cred, sizeof cred, "%s:%s", proxy.login, proxy.password);
        base64((const unsigned char *)cred, (size_t)len, b64);
        snprintf(auth_header, sizeof auth_header, "Proxy-Authorization: Basic %s", b64);
    }
    track_tcp = (proxy.is_http && proxy.is_auth) || proxy.is_socks5;
}

__attribute__((constructor)) static void drover_init(void)
{
    resolve();

    Dl_info info;
    if (dladdr((void *)&drover_init, &info) && info.dli_fname && info.dli_fname[0] == '/')
        snprintf(lib_path, sizeof lib_path, "%s", info.dli_fname);
    ssize_t n = readlink("/proc/self/exe", self_exe, sizeof self_exe - 1);
    self_exe[n > 0 ? n : 0] = '\0';

    const char *v = getenv("DROVER_PACKET");
    if (v && *v)
        snprintf(packet_path, sizeof packet_path, "%s", v);
    else
        path_next_to_lib(packet_path, sizeof packet_path, "drover-packet.bin");

    v = getenv("DROVER_LOG");
    log_level = v ? atoi(v) : 0;
    v = getenv("DROVER_LOG_FILE");
    if (v && *v)
        snprintf(log_path, sizeof log_path, "%s", v);
    else
        path_next_to_lib(log_path, sizeof log_path, "drover.log");

    char ini[4096];
    v = getenv("DROVER_INI");
    if (v && *v)
        snprintf(ini, sizeof ini, "%s", v);
    else
        path_next_to_lib(ini, sizeof ini, "drover.ini");
    load_ini(ini);
    setup_proxy();
}

/* ------------------------------------------------------------------ main process: --proxy-server */

static int is_discord_main(int argc, char **argv)
{
    if (!proxy.specified || !self_exe[0] || !argv)
        return 0;
    const char *base = strrchr(self_exe, '/');
    base = base ? base + 1 : self_exe;
    if (strncmp(base, "Discord", 7) != 0) /* Discord, DiscordCanary, DiscordPTB */
        return 0;
    for (int i = 1; i < argc && argv[i]; i++)
        if (strncmp(argv[i], "--type=", 7) == 0 || strncmp(argv[i], "--proxy-server", 14) == 0)
            return 0;
    return 1;
}

EXPORT int __libc_start_main(main_fn main_, int argc, char **argv, void (*init)(void), void (*fini)(void),
                             void (*rtld_fini)(void), void *stack_end)
{
    if (!real_libc_start_main)
        resolve();
    if (is_discord_main(argc, argv)) {
        char **nargv = malloc(((size_t)argc + 2) * sizeof *nargv);
        if (nargv) {
            nargv[0] = argv[0];
            nargv[1] = chrome_proxy_arg;
            for (int i = 1; i < argc; i++)
                nargv[i + 1] = argv[i];
            nargv[argc + 1] = NULL;
            drover_log(1, "main process: added %s%s", chrome_proxy_arg,
                       proxy.is_http && proxy.is_auth ? " (login added to proxy requests)" : "");
            return real_libc_start_main(main_, argc + 1, nargv, init, fini, rtld_fini, stack_end);
        }
    }
    return real_libc_start_main(main_, argc, argv, init, fini, rtld_fini, stack_end);
}

/* ------------------------------------------------------------------ per-fd state */

static void set_state(int fd, unsigned char v)
{
    if (fd >= 0 && fd < MAX_TRACKED_FD)
        __atomic_store_n(&fdstate[fd], v, __ATOMIC_RELEASE);
}

static void add_state(int fd, unsigned char bits)
{
    if (fd >= 0 && fd < MAX_TRACKED_FD)
        __atomic_fetch_or(&fdstate[fd], bits, __ATOMIC_ACQ_REL);
}

/* Returns (and clears) the ST_*_FRESH bits: non-zero exactly once, on a socket's first send. */
static int take_first_send(int fd)
{
    const unsigned char fresh = ST_UDP_FRESH | ST_TCP_FRESH;
    if (fd < 0 || fd >= MAX_TRACKED_FD || !(__atomic_load_n(&fdstate[fd], __ATOMIC_RELAXED) & fresh))
        return 0;
    return __atomic_fetch_and(&fdstate[fd], (unsigned char)~fresh, __ATOMIC_ACQ_REL) & fresh;
}

static int sock_is(int fd, int type, int protocol)
{
    int p = 0, t = 0;
    socklen_t l1 = sizeof p, l2 = sizeof t;
    return getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &p, &l1) == 0 && p == protocol &&
           getsockopt(fd, SOL_SOCKET, SO_TYPE, &t, &l2) == 0 && t == type;
}

/* ------------------------------------------------------------------ voice UDP */

/* Called right before the real first datagram goes out. to == NULL means "connected socket". */
static void udp_first_send(int fd, size_t len, const struct sockaddr *to, socklen_t tolen, const char *via)
{
    int saved_errno = errno;
    if (len != DISCOVERY_LEN || !sock_is(fd, SOCK_DGRAM, IPPROTO_UDP)) {
        if (len != DISCOVERY_LEN)
            drover_log(2, "first UDP datagram via %s was %zu bytes, left alone", via, len);
        errno = saved_errno;
        return;
    }

    size_t custom = 0;
    if (packet_path[0]) {
        int pf = open(packet_path, O_RDONLY | O_CLOEXEC);
        if (pf >= 0) {
            unsigned char *buf = malloc(MAX_PACKET);
            if (buf) {
                ssize_t r;
                while (custom < MAX_PACKET && (r = real_read(pf, buf + custom, MAX_PACKET - custom)) > 0)
                    custom += (size_t)r;
                if (custom > 0)
                    real_sendto(fd, buf, custom, 0, to, tolen);
                free(buf);
            }
            close(pf);
        }
    }

    unsigned char payload = 0;
    real_sendto(fd, &payload, 1, 0, to, tolen);
    payload = 1;
    real_sendto(fd, &payload, 1, 0, to, tolen);

    struct timespec ts = {0, 50 * 1000 * 1000};
    while (nanosleep(&ts, &ts) == -1 && errno == EINTR)
        ;

    if (custom)
        drover_log(1, "voice IP discovery via %s: sent drover-packet.bin (%zu bytes) + 0x00 + 0x01, waited 50 ms", via, custom);
    else
        drover_log(1, "voice IP discovery via %s: sent 0x00 + 0x01, waited 50 ms", via);
    errno = saved_errno;
}

/* ------------------------------------------------------------------ proxy TCP */

enum { TCP_PASS, TCP_CONSUMED };

/* Is the connected peer the configured proxy? (port always; address too when it's an IP literal) */
static int peer_is_proxy(int fd)
{
    struct sockaddr_storage ss;
    socklen_t l = sizeof ss;
    if (getpeername(fd, (struct sockaddr *)&ss, &l) != 0)
        return 0;

    char host[256];
    snprintf(host, sizeof host, "%s", proxy.host);
    size_t hl = strlen(host);
    if (hl >= 2 && host[0] == '[' && host[hl - 1] == ']') {
        host[hl - 1] = '\0';
        memmove(host, host + 1, hl - 1);
    }
    struct in_addr a4;
    struct in6_addr a6;
    int lit4 = inet_pton(AF_INET, host, &a4) == 1, lit6 = !lit4 && inet_pton(AF_INET6, host, &a6) == 1;

    if (ss.ss_family == AF_INET) {
        struct sockaddr_in *s = (struct sockaddr_in *)&ss;
        if (ntohs(s->sin_port) != proxy.port)
            return 0;
        return lit4 ? s->sin_addr.s_addr == a4.s_addr : !lit6;
    }
    if (ss.ss_family == AF_INET6) {
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)&ss;
        if (ntohs(s->sin6_port) != proxy.port)
            return 0;
        if (lit6)
            return memcmp(&s->sin6_addr, &a6, sizeof a6) == 0;
        if (lit4)
            return IN6_IS_ADDR_V4MAPPED(&s->sin6_addr) && memcmp(&s->sin6_addr.s6_addr[12], &a4, 4) == 0;
        return 1;
    }
    return 0;
}

/* A request meant for a proxy: "CONNECT host:port" or an absolute URL ("GET http://..."). */
static int is_proxy_request(const unsigned char *buf, size_t len)
{
    if (len >= 8 && memcmp(buf, "CONNECT ", 8) == 0)
        return 1;
    const unsigned char *eol = memmem(buf, len, "\r\n", 2);
    size_t line = eol ? (size_t)(eol - buf) : len;
    return memmem(buf, line, " http://", 8) || memmem(buf, line, " https://", 9);
}

/* drover's AddHttpProxyAuthorizationHeader: returns a malloc'd copy with "User-Agent: ..." replaced
 * by "Proxy-Authorization: Basic ...\r\nX: XXX" of exactly the same length, or NULL. */
static unsigned char *with_proxy_auth(const unsigned char *buf, size_t len)
{
    if (memmem(buf, len, "\r\nProxy-Authorization: ", 23))
        return NULL;
    const unsigned char *ua = memmem(buf, len, "User-Agent:", 11);
    if (!ua)
        return NULL;
    const unsigned char *end = memmem(ua, len - (size_t)(ua - buf), "\r\n", 2);
    if (!end)
        return NULL;
    size_t ua_len = (size_t)(end - ua), h_len = strlen(auth_header);
    if (ua_len < h_len + 6)
        return NULL;
    unsigned char *copy = malloc(len);
    if (!copy)
        return NULL;
    memcpy(copy, buf, len);
    unsigned char *p = copy + (ua - buf);
    memcpy(p, auth_header, h_len);
    memcpy(p + h_len, "\r\nX: ", 5);
    memset(p + h_len + 5, 'X', ua_len - h_len - 5);
    return copy;
}

/* drover's ConvertHttpToSocks5: answers "CONNECT host:port" with a SOCKS5 handshake instead. */
static int socks5_from_connect(int fd, const unsigned char *buf, size_t len)
{
    if (len < 9 || memcmp(buf, "CONNECT ", 8) != 0)
        return 0;
    size_t i = 8, host_start = 8;
    while (i < len && (isalnum(buf[i]) || buf[i] == '.' || buf[i] == '-'))
        i++;
    size_t host_len = i - host_start;
    if (host_len == 0 || host_len > 255 || i >= len || buf[i] != ':')
        return 0;
    unsigned port = 0;
    size_t digits = ++i;
    while (i < len && isdigit(buf[i]) && i - digits < 5)
        port = port * 10 + (unsigned)(buf[i++] - '0');
    if (i == digits || port == 0 || port > 65535)
        return 0;

    if (real_send(fd, "\x05\x01\x00", 3, MSG_NOSIGNAL) != 3)
        return 0;
    struct pollfd p = {fd, POLLIN, 0};
    int pr;
    while ((pr = poll(&p, 1, 10000)) == -1 && errno == EINTR)
        ;
    unsigned char reply[2];
    if (pr < 1 || real_recv(fd, reply, 2, 0) != 2 || reply[0] != 5 || reply[1] != 0)
        return 0;

    unsigned char req[262];
    size_t n = 0;
    req[n++] = 5; req[n++] = 1; req[n++] = 0; req[n++] = 3; req[n++] = (unsigned char)host_len;
    memcpy(req + n, buf + host_start, host_len);
    n += host_len;
    req[n++] = (unsigned char)(port >> 8);
    req[n++] = (unsigned char)(port & 0xff);
    if (real_send(fd, req, n, MSG_NOSIGNAL) != (ssize_t)n)
        return 0;

    add_state(fd, ST_SOCKS_REPLY);
    drover_log(1, "SOCKS5: turned CONNECT %.*s:%u into a SOCKS5 request", (int)host_len, buf + host_start, port);
    return 1;
}

/* First write on a tracked TCP socket. May set *copy to a modified buffer (caller frees). */
static int tcp_first_send(int fd, const void *data, size_t len, unsigned char **copy)
{
    int saved_errno = errno, result = TCP_PASS;
    const unsigned char *buf = data;
    *copy = NULL;
    if (buf && len && sock_is(fd, SOCK_STREAM, IPPROTO_TCP) && is_proxy_request(buf, len) && peer_is_proxy(fd)) {
        if (proxy.is_socks5 && socks5_from_connect(fd, buf, len))
            result = TCP_CONSUMED;
        else if (proxy.is_http && proxy.is_auth && (*copy = with_proxy_auth(buf, len))) {
            const unsigned char *eol = memmem(buf, len, "\r\n", 2);
            size_t line = eol ? (size_t)(eol - buf) : len;
            drover_log(1, "HTTP proxy: added Proxy-Authorization to \"%.*s\"", (int)(line < 200 ? line : 200), buf);
        }
    }
    errno = saved_errno;
    return result;
}

/* If a modified first write could not go out at all, let the retry be handled again. */
static void rearm_if_unsent(int fd, ssize_t r)
{
    if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
        int e = errno;
        add_state(fd, ST_TCP_FRESH);
        errno = e;
    }
}

/* Reads the whole SOCKS5 CONNECT reply. Returns 1 = success, 2 = failure, 0 = nothing has
 * arrived yet (non-blocking socket; the caller gets EAGAIN and comes back). */
static int read_socks_reply(int fd)
{
    unsigned char r[262];
    size_t got = 0, need = 5;
    while (got < need) {
        ssize_t n = real_recv(fd, r + got, need - got, 0);
        if (n > 0) {
            got += (size_t)n;
            if (need == 5 && got >= 5) {
                need = r[3] == 1 ? 10 : r[3] == 4 ? 22 : r[3] == 3 ? 7 + (size_t)r[4] : 0;
                if (!need || r[0] != 5)
                    return 2;
            }
        } else if (n == 0) {
            return 2;
        } else if (errno == EINTR) {
            continue;
        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (got == 0)
                return 0;
            struct pollfd p = {fd, POLLIN, 0};
            if (poll(&p, 1, 10000) < 1)
                return 2;
        } else {
            return 2;
        }
    }
    return r[1] == 0 ? 1 : 2;
}

/* drover's MyRecv, for every read-type call on a socket waiting for the SOCKS5 reply.
 * Returns bytes for the caller, -1 with errno, or -2 for "not ours, do the real call". */
static ssize_t socks_read(int fd, void *buf, size_t cap, int peek)
{
    static const char ok[] = "HTTP/1.1 200 Connection Established\r\n\r\n";
    static const char bad[] = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
    if (fd < 0 || fd >= MAX_TRACKED_FD || cap == 0 ||
        !(__atomic_load_n(&fdstate[fd], __ATOMIC_ACQUIRE) & (ST_SOCKS_REPLY | ST_FAKE_REPLY)))
        return -2;
    int saved_errno = errno;
    if (!sock_is(fd, SOCK_STREAM, IPPROTO_TCP)) { /* the socket was closed and its fd reused */
        __atomic_fetch_and(&fdstate[fd], (unsigned char)~(ST_SOCKS_REPLY | ST_FAKE_REPLY), __ATOMIC_ACQ_REL);
        errno = saved_errno;
        return -2;
    }
    if (__atomic_fetch_and(&fdstate[fd], (unsigned char)~ST_SOCKS_REPLY, __ATOMIC_ACQ_REL) & ST_SOCKS_REPLY) {
        int kind = read_socks_reply(fd);
        if (kind == 0) {
            add_state(fd, ST_SOCKS_REPLY);
            errno = EAGAIN;
            return -1;
        }
        fake_kind[fd] = (unsigned char)kind;
        fake_off[fd] = 0;
        add_state(fd, ST_FAKE_REPLY);
    }
    if (!(__atomic_load_n(&fdstate[fd], __ATOMIC_ACQUIRE) & ST_FAKE_REPLY)) {
        errno = saved_errno;
        return -2;
    }
    const char *msg = fake_kind[fd] == 1 ? ok : bad;
    size_t len = fake_kind[fd] == 1 ? sizeof ok - 1 : sizeof bad - 1, off = fake_off[fd];
    size_t n = len - off < cap ? len - off : cap;
    memcpy(buf, msg + off, n);
    if (!peek) {
        fake_off[fd] = (unsigned char)(off + n);
        if (off + n >= len)
            __atomic_fetch_and(&fdstate[fd], (unsigned char)~ST_FAKE_REPLY, __ATOMIC_ACQ_REL);
    }
    errno = saved_errno;
    return (ssize_t)n;
}

static size_t iov_total(const struct iovec *iov, size_t n)
{
    size_t total = 0;
    for (size_t i = 0; i < n; i++)
        total += iov[i].iov_len;
    return total;
}

/* ------------------------------------------------------------------ hooks: sockets */

EXPORT int socket(int domain, int type, int protocol)
{
    if (!real_socket)
        resolve();
    int fd = real_socket(domain, type, protocol);
    if (fd >= 0) {
        int inet = domain == AF_INET || domain == AF_INET6, t = type & 0xf;
        unsigned char st = 0;
        if (inet && t == SOCK_DGRAM && (protocol == 0 || protocol == IPPROTO_UDP))
            st = ST_UDP_FRESH;
        else if (inet && track_tcp && t == SOCK_STREAM && (protocol == 0 || protocol == IPPROTO_TCP))
            st = ST_TCP_FRESH;
        set_state(fd, st);
    }
    return fd;
}

EXPORT ssize_t sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *to, socklen_t tolen)
{
    if (!real_sendto)
        resolve();
    int first = take_first_send(fd);
    if (first & ST_UDP_FRESH)
        udp_first_send(fd, len, to, tolen, "sendto");
    if (first & ST_TCP_FRESH) {
        unsigned char *copy;
        if (tcp_first_send(fd, buf, len, &copy) == TCP_CONSUMED)
            return (ssize_t)len;
        if (copy) {
            ssize_t r = real_sendto(fd, copy, len, flags, to, tolen);
            rearm_if_unsent(fd, r);
            int e = errno;
            free(copy);
            errno = e;
            return r;
        }
    }
    return real_sendto(fd, buf, len, flags, to, tolen);
}

EXPORT ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    if (!real_send)
        resolve();
    int first = take_first_send(fd);
    if (first & ST_UDP_FRESH)
        udp_first_send(fd, len, NULL, 0, "send");
    if (first & ST_TCP_FRESH) {
        unsigned char *copy;
        if (tcp_first_send(fd, buf, len, &copy) == TCP_CONSUMED)
            return (ssize_t)len;
        if (copy) {
            ssize_t r = real_send(fd, copy, len, flags);
            rearm_if_unsent(fd, r);
            int e = errno;
            free(copy);
            errno = e;
            return r;
        }
    }
    return real_send(fd, buf, len, flags);
}

/* A connected socket can also be written to with write()/writev(). */
EXPORT ssize_t write(int fd, const void *buf, size_t len)
{
    if (!real_write)
        resolve();
    int first = take_first_send(fd);
    if (first & ST_UDP_FRESH)
        udp_first_send(fd, len, NULL, 0, "write");
    if (first & ST_TCP_FRESH) {
        unsigned char *copy;
        if (tcp_first_send(fd, buf, len, &copy) == TCP_CONSUMED)
            return (ssize_t)len;
        if (copy) {
            ssize_t r = real_write(fd, copy, len);
            rearm_if_unsent(fd, r);
            int e = errno;
            free(copy);
            errno = e;
            return r;
        }
    }
    return real_write(fd, buf, len);
}

EXPORT ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!real_sendmsg)
        resolve();
    int first = msg ? take_first_send(fd) : 0;
    if (first & ST_UDP_FRESH)
        udp_first_send(fd, iov_total(msg->msg_iov, msg->msg_iovlen), (const struct sockaddr *)msg->msg_name,
                       msg->msg_name ? msg->msg_namelen : 0, "sendmsg");
    if ((first & ST_TCP_FRESH) && msg->msg_iovlen == 1) {
        unsigned char *copy;
        size_t len = msg->msg_iov[0].iov_len;
        if (tcp_first_send(fd, msg->msg_iov[0].iov_base, len, &copy) == TCP_CONSUMED)
            return (ssize_t)len;
        if (copy) {
            struct iovec iov = {copy, len};
            struct msghdr m = *msg;
            m.msg_iov = &iov;
            ssize_t r = real_sendmsg(fd, &m, flags);
            rearm_if_unsent(fd, r);
            int e = errno;
            free(copy);
            errno = e;
            return r;
        }
    }
    return real_sendmsg(fd, msg, flags);
}

EXPORT ssize_t writev(int fd, const struct iovec *iov, int iovcnt)
{
    if (!real_writev)
        resolve();
    int first = (iov && iovcnt > 0) ? take_first_send(fd) : 0;
    if (first & ST_UDP_FRESH)
        udp_first_send(fd, iov_total(iov, (size_t)iovcnt), NULL, 0, "writev");
    if ((first & ST_TCP_FRESH) && iovcnt == 1) {
        unsigned char *copy;
        size_t len = iov[0].iov_len;
        if (tcp_first_send(fd, iov[0].iov_base, len, &copy) == TCP_CONSUMED)
            return (ssize_t)len;
        if (copy) {
            struct iovec v = {copy, len};
            ssize_t r = real_writev(fd, &v, 1);
            rearm_if_unsent(fd, r);
            int e = errno;
            free(copy);
            errno = e;
            return r;
        }
    }
    return real_writev(fd, iov, iovcnt);
}

EXPORT int sendmmsg(int fd, struct mmsghdr *vec, unsigned int n, int flags)
{
    if (!real_sendmmsg)
        resolve();
    int first = (vec && n > 0) ? take_first_send(fd) : 0;
    if (first & ST_UDP_FRESH) {
        const struct msghdr *m = &vec[0].msg_hdr;
        udp_first_send(fd, iov_total(m->msg_iov, m->msg_iovlen), (const struct sockaddr *)m->msg_name,
                       m->msg_name ? m->msg_namelen : 0, "sendmmsg");
    }
    return real_sendmmsg(fd, vec, n, flags);
}

EXPORT ssize_t read(int fd, void *buf, size_t len)
{
    if (!real_read)
        resolve();
    ssize_t r = socks_read(fd, buf, len, 0);
    return r != -2 ? r : real_read(fd, buf, len);
}

EXPORT ssize_t recv(int fd, void *buf, size_t len, int flags)
{
    if (!real_recv)
        resolve();
    ssize_t r = socks_read(fd, buf, len, flags & MSG_PEEK);
    return r != -2 ? r : real_recv(fd, buf, len, flags);
}

EXPORT ssize_t recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *from, socklen_t *fromlen)
{
    if (!real_recvfrom)
        resolve();
    ssize_t r = socks_read(fd, buf, len, flags & MSG_PEEK);
    if (r != -2) {
        if (fromlen)
            *fromlen = 0;
        return r;
    }
    return real_recvfrom(fd, buf, len, flags, from, fromlen);
}

EXPORT ssize_t recvmsg(int fd, struct msghdr *msg, int flags)
{
    if (!real_recvmsg)
        resolve();
    if (msg && msg->msg_iovlen >= 1) {
        ssize_t r = socks_read(fd, msg->msg_iov[0].iov_base, msg->msg_iov[0].iov_len, flags & MSG_PEEK);
        if (r != -2) {
            if (r >= 0) {
                msg->msg_namelen = 0;
                msg->msg_controllen = 0;
                msg->msg_flags = 0;
            }
            return r;
        }
    }
    return real_recvmsg(fd, msg, flags);
}

EXPORT ssize_t readv(int fd, const struct iovec *iov, int iovcnt)
{
    if (!real_readv)
        resolve();
    if (iov && iovcnt >= 1) {
        ssize_t r = socks_read(fd, iov[0].iov_base, iov[0].iov_len, 0);
        if (r != -2)
            return r;
    }
    return real_readv(fd, iov, iovcnt);
}

/* ------------------------------------------------------------------ keep the library in child processes
 * Runs in the child between fork() and exec(): no malloc, no locks, no logging here. */

static int targets_self(const char *file)
{
    if (!file || !lib_path[0])
        return 0;
    return strcmp(file, "/proc/self/exe") == 0 || (self_exe[0] && strcmp(file, self_exe) == 0);
}

static size_t append(char *dst, size_t pos, size_t cap, const char *src)
{
    while (*src && pos + 1 < cap)
        dst[pos++] = *src++;
    dst[pos] = '\0';
    return pos;
}

static size_t env_count(char *const envp[])
{
    size_t n = 0;
    while (envp && envp[n])
        n++;
    return n;
}

/* Copies envp into out[] (room for env_count(envp) + 2 entries) with this library added to
 * LD_PRELOAD. Returns 0 if nothing needs changing. */
static int env_with_preload(char *const envp[], char **out)
{
    size_t n = 0, ld = (size_t)-1;
    for (; envp && envp[n]; n++) {
        out[n] = envp[n];
        if (strncmp(envp[n], "LD_PRELOAD=", 11) == 0)
            ld = n;
    }
    if (ld != (size_t)-1 && strstr(envp[ld] + 11, lib_path))
        return 0;
    size_t pos = append(preload_buf, 0, sizeof preload_buf, "LD_PRELOAD=");
    pos = append(preload_buf, pos, sizeof preload_buf, lib_path);
    if (ld != (size_t)-1 && envp[ld][11]) {
        pos = append(preload_buf, pos, sizeof preload_buf, ":");
        pos = append(preload_buf, pos, sizeof preload_buf, envp[ld] + 11);
    }
    if (pos + 1 >= sizeof preload_buf)
        return 0;
    if (ld != (size_t)-1)
        out[ld] = preload_buf;
    else
        out[n++] = preload_buf;
    out[n] = NULL;
    return 1;
}

/* Each hook chains to the *same* function in the next library (zypak overrides execvp to
 * reroute Chromium's sandbox launch, so it must not be skipped). */

EXPORT int execve(const char *path, char *const argv[], char *const envp[])
{
    if (!real_execve)
        resolve();
    char *newenv[targets_self(path) ? env_count(envp) + 2 : 1];
    if (targets_self(path) && env_with_preload(envp, newenv))
        envp = newenv;
    return real_execve(path, argv, envp);
}

EXPORT int execvpe(const char *file, char *const argv[], char *const envp[])
{
    if (!real_execvpe)
        resolve();
    char *newenv[targets_self(file) ? env_count(envp) + 2 : 1];
    if (targets_self(file) && env_with_preload(envp, newenv))
        envp = newenv;
    return real_execvpe(file, argv, envp);
}

/* execv/execvp take the environment from `environ`: point it at the amended copy for the call. */
static int exec_with_environ(int (*fn)(const char *, char *const[]), const char *file, char *const argv[])
{
    if (!targets_self(file))
        return fn(file, argv);
    char *newenv[env_count(environ) + 2];
    char **saved = environ;
    if (env_with_preload(environ, newenv))
        environ = newenv;
    int ret = fn(file, argv); /* only returns on failure */
    int err = errno;
    environ = saved;
    errno = err;
    return ret;
}

EXPORT int execv(const char *path, char *const argv[])
{
    if (!real_execv)
        resolve();
    return exec_with_environ(real_execv, path, argv);
}

EXPORT int execvp(const char *file, char *const argv[])
{
    if (!real_execvp)
        resolve();
    return exec_with_environ(real_execvp, file, argv);
}
