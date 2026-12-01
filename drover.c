/*
 * libdrover.so - Linux port of discord-drover's "Direct mode"
 * (https://github.com/hdrover/discord-drover), loaded with LD_PRELOAD.
 *
 * What it does (same as drover's MyWSASendTo):
 *   When a newly created UDP socket sends its FIRST datagram and that datagram is
 *   74 bytes long (Discord's voice "IP discovery" packet), it first sends
 *     1. the contents of drover-packet.bin, if that file exists (re-read every time),
 *     2. a 1-byte datagram 0x00,
 *     3. a 1-byte datagram 0x01,
 *   to the same destination, waits 50 ms, then lets the real packet go.
 *   Everything else (TCP, later UDP packets, other sizes) is untouched. No proxy.
 *
 * Getting into the voice process (the Linux counterpart of drover's CreateProcessW hook):
 *   Flatpak Discord starts through zypak, which unsets LD_PRELOAD in the main process, so
 *   Discord's child processes (the renderer, which runs voice, GPU, utilities) would not
 *   inherit this library. So when a process that has it loaded exec()s Discord's own binary,
 *   this library is added back to LD_PRELOAD for the new process. Load it into the main
 *   process with ZYPAK_LD_PRELOAD (Flatpak) or plain LD_PRELOAD (other installs).
 *
 * Environment:
 *   DROVER_PACKET   path of the optional extra packet (default: drover-packet.bin next to this .so)
 *   DROVER_LOG      0 = off (default), 1 = log each injection, 2 = also log first UDP sends that were left alone
 *   DROVER_LOG_FILE log path (default: drover.log next to this .so)
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#define EXPORT __attribute__((visibility("default")))
#define DISCOVERY_LEN 74
#define MAX_TRACKED_FD 65536
#define MAX_PACKET 65507

static int (*real_socket)(int, int, int);
static ssize_t (*real_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*real_send)(int, const void *, size_t, int);
static ssize_t (*real_sendmsg)(int, const struct msghdr *, int);
static int (*real_sendmmsg)(int, struct mmsghdr *, unsigned int, int);
static ssize_t (*real_write)(int, const void *, size_t);
static ssize_t (*real_writev)(int, const struct iovec *, int);
static int (*real_execve)(const char *, char *const[], char *const[]);
static int (*real_execvpe)(const char *, char *const[], char *const[]);
static int (*real_execv)(const char *, char *const[]);
static int (*real_execvp)(const char *, char *const[]);

extern char **environ;

/* armed[fd] == 1: fd is an IPv4/IPv6 UDP socket made by socket() that has not sent anything yet. */
static unsigned char armed[MAX_TRACKED_FD];

static char packet_path[4096];
static char log_path[4096];
static int log_level;

static char lib_path[4096];     /* absolute path of this .so */
static char self_exe[4096];     /* this process's executable, e.g. /app/discord/Discord */
static char preload_buf[8192];  /* "LD_PRELOAD=..." built at exec time (static: no malloc after fork) */

static void resolve(void)
{
    real_socket = (int (*)(int, int, int))dlsym(RTLD_NEXT, "socket");
    real_sendto = (ssize_t (*)(int, const void *, size_t, int, const struct sockaddr *, socklen_t))dlsym(RTLD_NEXT, "sendto");
    real_send = (ssize_t (*)(int, const void *, size_t, int))dlsym(RTLD_NEXT, "send");
    real_sendmsg = (ssize_t (*)(int, const struct msghdr *, int))dlsym(RTLD_NEXT, "sendmsg");
    real_sendmmsg = (int (*)(int, struct mmsghdr *, unsigned int, int))dlsym(RTLD_NEXT, "sendmmsg");
    real_write = (ssize_t (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    real_writev = (ssize_t (*)(int, const struct iovec *, int))dlsym(RTLD_NEXT, "writev");
    real_execve = (int (*)(const char *, char *const[], char *const[]))dlsym(RTLD_NEXT, "execve");
    real_execvpe = (int (*)(const char *, char *const[], char *const[]))dlsym(RTLD_NEXT, "execvpe");
    real_execv = (int (*)(const char *, char *const[]))dlsym(RTLD_NEXT, "execv");
    real_execvp = (int (*)(const char *, char *const[]))dlsym(RTLD_NEXT, "execvp");
}

static void path_next_to_lib(char *out, size_t outlen, const char *name)
{
    out[0] = '\0';
    const char *slash = strrchr(lib_path, '/');
    if (!slash)
        return;
    snprintf(out, outlen, "%.*s/%s", (int)(slash - lib_path), lib_path, name);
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
}

static void drover_log(int level, const char *fmt, ...)
{
    if (log_level < level || !log_path[0])
        return;
    int lf = open(log_path, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC, 0600);
    if (lf < 0)
        return;
    char line[512], comm[64] = "?";
    int cf = open("/proc/self/comm", O_RDONLY | O_CLOEXEC);
    if (cf >= 0) {
        ssize_t n = read(cf, comm, sizeof comm - 1);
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

/* True exactly once per armed UDP socket: on its first outgoing call. */
static int take_first_send(int fd)
{
    if (fd < 0 || fd >= MAX_TRACKED_FD || !__atomic_load_n(&armed[fd], __ATOMIC_RELAXED))
        return 0;
    return __atomic_exchange_n(&armed[fd], 0, __ATOMIC_ACQ_REL);
}

static int still_udp(int fd)
{
    int proto = 0, type = 0;
    socklen_t l1 = sizeof proto, l2 = sizeof type;
    return getsockopt(fd, SOL_SOCKET, SO_PROTOCOL, &proto, &l1) == 0 && proto == IPPROTO_UDP &&
           getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &l2) == 0 && type == SOCK_DGRAM;
}

/* Called right before the real first datagram goes out. to == NULL means "connected socket". */
static void first_send(int fd, size_t len, const struct sockaddr *to, socklen_t tolen, const char *via)
{
    int saved_errno = errno;
    if (len != DISCOVERY_LEN || !still_udp(fd)) {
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
                while (custom < MAX_PACKET && (r = read(pf, buf + custom, MAX_PACKET - custom)) > 0)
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

static size_t iov_total(const struct iovec *iov, size_t n)
{
    size_t total = 0;
    for (size_t i = 0; i < n; i++)
        total += iov[i].iov_len;
    return total;
}

EXPORT int socket(int domain, int type, int protocol)
{
    if (!real_socket)
        resolve();
    int fd = real_socket(domain, type, protocol);
    if (fd >= 0 && fd < MAX_TRACKED_FD) {
        int udp = (domain == AF_INET || domain == AF_INET6) && (type & 0xf) == SOCK_DGRAM &&
                  (protocol == 0 || protocol == IPPROTO_UDP);
        __atomic_store_n(&armed[fd], (unsigned char)udp, __ATOMIC_RELEASE);
    }
    return fd;
}

EXPORT ssize_t sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *to, socklen_t tolen)
{
    if (!real_sendto)
        resolve();
    if (take_first_send(fd))
        first_send(fd, len, to, tolen, "sendto");
    return real_sendto(fd, buf, len, flags, to, tolen);
}

EXPORT ssize_t send(int fd, const void *buf, size_t len, int flags)
{
    if (!real_send)
        resolve();
    if (take_first_send(fd))
        first_send(fd, len, NULL, 0, "send");
    return real_send(fd, buf, len, flags);
}

EXPORT ssize_t sendmsg(int fd, const struct msghdr *msg, int flags)
{
    if (!real_sendmsg)
        resolve();
    if (msg && take_first_send(fd))
        first_send(fd, iov_total(msg->msg_iov, msg->msg_iovlen), (const struct sockaddr *)msg->msg_name,
                   msg->msg_name ? msg->msg_namelen : 0, "sendmsg");
    return real_sendmsg(fd, msg, flags);
}

EXPORT int sendmmsg(int fd, struct mmsghdr *vec, unsigned int n, int flags)
{
    if (!real_sendmmsg)
        resolve();
    if (vec && n > 0 && take_first_send(fd)) {
        const struct msghdr *m = &vec[0].msg_hdr;
        first_send(fd, iov_total(m->msg_iov, m->msg_iovlen), (const struct sockaddr *)m->msg_name,
                   m->msg_name ? m->msg_namelen : 0, "sendmmsg");
    }
    return real_sendmmsg(fd, vec, n, flags);
}

/* A connected UDP socket can also be written to with write()/writev(). */
EXPORT ssize_t write(int fd, const void *buf, size_t len)
{
    if (!real_write)
        resolve();
    if (take_first_send(fd))
        first_send(fd, len, NULL, 0, "write");
    return real_write(fd, buf, len);
}

EXPORT ssize_t writev(int fd, const struct iovec *iov, int iovcnt)
{
    if (!real_writev)
        resolve();
    if (iov && iovcnt > 0 && take_first_send(fd))
        first_send(fd, iov_total(iov, (size_t)iovcnt), NULL, 0, "writev");
    return real_writev(fd, iov, iovcnt);
}

/* ---- Keep this library loaded in Discord's child processes ----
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
