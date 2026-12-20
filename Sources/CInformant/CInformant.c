#include "CInformant.h"

#ifdef __APPLE__

#include <CoreFoundation/CoreFoundation.h>
#include <arpa/inet.h>
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <libproc.h>
#include <net/bpf.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <unistd.h>
#include <zlib.h>

#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
#include <sandbox.h>

// MARK: - gzip

int64_t inf_gunzip(const uint8_t *data, size_t len, size_t max_out, void *ctx, inf_chunk_callback cb) {
    if (len > UINT32_MAX) return -1;
    z_stream z;
    memset(&z, 0, sizeof z);
    // 16 + MAX_WBITS: gzip only, with its checksum verified.
    if (inflateInit2(&z, 16 + MAX_WBITS) != Z_OK) return -1;
    z.next_in = (Bytef *)data;
    z.avail_in = (uInt)len;
    uint8_t out[65536];
    size_t total = 0;
    int r = Z_OK;
    while (r == Z_OK) {
        z.next_out = out;
        z.avail_out = sizeof out;
        r = inflate(&z, Z_NO_FLUSH);
        size_t n = sizeof out - z.avail_out;
        if ((r != Z_OK && r != Z_STREAM_END) || n > max_out - total) {
            r = Z_DATA_ERROR;
            break;
        }
        if (n > 0) cb(ctx, out, n);
        total += n;
    }
    inflateEnd(&z);
    return r == Z_STREAM_END ? (int64_t)total : -1;
}

// MARK: - libproc socket enumeration

static int fill_from_insockinfo(inf_socket_t *s, const struct in_sockinfo *ini) {
    s->lport = ntohs((uint16_t)ini->insi_lport);
    s->rport = ntohs((uint16_t)ini->insi_fport);
    memset(s->local, 0, 16);
    memset(s->remote, 0, 16);
    if (ini->insi_vflag & INI_IPV4) {
        s->family = 4;
        memcpy(s->local, &ini->insi_laddr.ina_46.i46a_addr4, 4);
        memcpy(s->remote, &ini->insi_faddr.ina_46.i46a_addr4, 4);
        static const uint8_t zero4[4] = {0};
        return memcmp(s->remote, zero4, 4) != 0;
    }
    if (ini->insi_vflag & INI_IPV6) {
        s->family = 6;
        memcpy(s->local, &ini->insi_laddr.ina_6, 16);
        memcpy(s->remote, &ini->insi_faddr.ina_6, 16);
        static const uint8_t zero[16] = {0};
        return memcmp(s->remote, zero, 16) != 0;
    }
    return 0;
}

int inf_list_sockets(inf_socket_t *out, int max) {
    int cap = proc_listallpids(NULL, 0);
    if (cap <= 0) return -1;
    cap += 64;
    pid_t *pids = calloc((size_t)cap, sizeof(pid_t));
    if (!pids) return -1;
    int npids = proc_listallpids(pids, cap * (int)sizeof(pid_t));
    int count = 0;
    for (int i = 0; i < npids && count < max; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;
        int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (size <= 0) continue;
        struct proc_fdinfo *fds = malloc((size_t)size);
        if (!fds) continue;
        size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, size);
        int nfds = size > 0 ? size / (int)PROC_PIDLISTFD_SIZE : 0;
        for (int f = 0; f < nfds && count < max; f++) {
            if (fds[f].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo si;
            if (proc_pidfdinfo(pid, fds[f].proc_fd, PROC_PIDFDSOCKETINFO, &si, PROC_PIDFDSOCKETINFO_SIZE) !=
                PROC_PIDFDSOCKETINFO_SIZE)
                continue;
            if (si.psi.soi_family != AF_INET && si.psi.soi_family != AF_INET6) continue;
            inf_socket_t s;
            memset(&s, 0, sizeof(s));
            s.pid = pid;
            proc_name(pid, s.procname, sizeof(s.procname));
            if (si.psi.soi_kind == SOCKINFO_TCP) {
                s.proto = 6;
                s.tcp_state = si.psi.soi_proto.pri_tcp.tcpsi_state;
                if (!fill_from_insockinfo(&s, &si.psi.soi_proto.pri_tcp.tcpsi_ini)) continue;
            } else if (si.psi.soi_kind == SOCKINFO_IN && si.psi.soi_protocol == IPPROTO_UDP) {
                s.proto = 17;
                s.tcp_state = -1;
                if (!fill_from_insockinfo(&s, &si.psi.soi_proto.pri_in)) continue;
            } else {
                continue;
            }
            out[count++] = s;
        }
        free(fds);
    }
    free(pids);
    return count;
}

int inf_proc_path(int32_t pid, char *buf, uint32_t len) {
    return proc_pidpath(pid, buf, len);
}

// The public macOS headers leave this flavor out. The number and layout come
// from Apple's open source xnu (bsd/sys/proc_info.h) and are 56 bytes on every
// macOS since 10.9.
#define INF_PIDUNIQIDENTIFIERINFO 17
struct inf_uniqidentifierinfo {
    uint8_t p_uuid[16];  // UUID of the main executable
    uint64_t p_uniqueid; // never reused, unlike the pid
    uint64_t p_puniqueid;
    int32_t p_idversion;
    int32_t p_orig_ppidversion;
    uint64_t p_reserve2;
    uint64_t p_reserve3;
};
_Static_assert(sizeof(struct inf_uniqidentifierinfo) == 56, "proc_uniqidentifierinfo is 56 bytes");

int inf_proc_unique(int32_t pid, uint64_t *upid, uint8_t uuid[16]) {
    struct inf_uniqidentifierinfo info;
    if (proc_pidinfo(pid, INF_PIDUNIQIDENTIFIERINFO, 0, &info, (int)sizeof(info)) != (int)sizeof(info)) return 0;
    *upid = info.p_uniqueid;
    memcpy(uuid, info.p_uuid, 16);
    return 1;
}

uint64_t inf_proc_start_usec(int32_t pid) {
    struct proc_bsdinfo info;
    if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, PROC_PIDTBSDINFO_SIZE) != PROC_PIDTBSDINFO_SIZE) return 0;
    return info.pbi_start_tvsec * 1000000ULL + info.pbi_start_tvusec;
}

// MARK: - BPF

int inf_bpf_open_dns(const char *ifname, int *link_header_len, int *buffer_len) {
    int fd = -1;
    char dev[32];
    for (int i = 0; i < 256; i++) {
        snprintf(dev, sizeof(dev), "/dev/bpf%d", i);
        fd = open(dev, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) break;
        if (errno != EBUSY) return -1;
    }
    if (fd < 0) return -1;

    u_int blen = 128 * 1024;
    struct ifreq ifr;
    u_int one = 1, dlt = 0;
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
    // Capture outgoing queries too, so responses can be matched to them.
    if (ioctl(fd, BIOCSBLEN, &blen) < 0 || ioctl(fd, BIOCSETIF, &ifr) < 0 || ioctl(fd, BIOCIMMEDIATE, &one) < 0 ||
        ioctl(fd, BIOCSSEESENT, &one) < 0 || ioctl(fd, BIOCGDLT, &dlt) < 0 || ioctl(fd, BIOCGBLEN, &blen) < 0) {
        close(fd);
        return -1;
    }
    u_int L;
    switch (dlt) {
    case DLT_EN10MB:
        L = 14;
        break;
    case DLT_NULL:
        L = 4;
        break;
#ifdef DLT_LOOP
    case DLT_LOOP:
        L = 4;
        break;
#endif
    case DLT_RAW:
        L = 0;
        break;
    default:
        close(fd);
        return -1;
    }

    // Pass only UDP packets to or from port 53, without later fragments.
    struct bpf_insn insns[] = {
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS, L),               // 0  A = first IP byte
        BPF_STMT(BPF_ALU + BPF_AND + BPF_K, 0xf0),           // 1  A = version << 4
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x40, 0, 10),    // 2  IPv4? else -> 13
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS, L + 9),           // 3  protocol
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 17, 0, 16),      // 4  UDP? else -> 21
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, L + 6),           // 5  flags/fragment offset
        BPF_JUMP(BPF_JMP + BPF_JSET + BPF_K, 0x1fff, 14, 0), // 6 later fragment -> 21
        BPF_STMT(BPF_LDX + BPF_B + BPF_MSH, L),              // 7  X = IP header length
        BPF_STMT(BPF_LD + BPF_H + BPF_IND, L),               // 8  UDP source port
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 53, 10, 0),      // 9  53 -> 20
        BPF_STMT(BPF_LD + BPF_H + BPF_IND, L + 2),           // 10 UDP destination port
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 53, 8, 9),       // 11 53 -> 20 else 21
        BPF_STMT(BPF_RET + BPF_K, 0),                        // 12 (unused)
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 0x60, 0, 7),     // 13 IPv6? else -> 21
        BPF_STMT(BPF_LD + BPF_B + BPF_ABS, L + 6),           // 14 next header
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 17, 0, 5),       // 15 UDP? else -> 21
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, L + 40),          // 16 UDP source port
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 53, 2, 0),       // 17 53 -> 20
        BPF_STMT(BPF_LD + BPF_H + BPF_ABS, L + 42),          // 18 UDP destination port
        BPF_JUMP(BPF_JMP + BPF_JEQ + BPF_K, 53, 0, 1),       // 19 53 -> 20 else 21
        BPF_STMT(BPF_RET + BPF_K, 65535),                    // 20 accept
        BPF_STMT(BPF_RET + BPF_K, 0),                        // 21 drop
    };
    struct bpf_program prog = {sizeof(insns) / sizeof(insns[0]), insns};
    // macOS has no BIOCLOCK. The helper's sandbox denies ioctls instead.
    if (ioctl(fd, BIOCSETF, &prog) < 0) {
        close(fd);
        return -1;
    }
    *link_header_len = (int)L;
    *buffer_len = (int)blen;
    return fd;
}

int inf_bpf_try_reconfigure(int fd, const char *ifname) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strlcpy(ifr.ifr_name, ifname, sizeof(ifr.ifr_name));
    if (ioctl(fd, BIOCSETIF, &ifr) == 0) return 0;
    return errno ? errno : -1;
}

// MARK: - Privilege drop and sandbox

int inf_drop_privileges(void) {
    struct passwd *pw = getpwnam("nobody");
    uid_t uid = pw ? pw->pw_uid : (uid_t)-2;
    gid_t gid = pw ? pw->pw_gid : (gid_t)-2;
    if (setgroups(1, &gid) != 0) return -1;
    if (setgid(gid) != 0 || setegid(gid) != 0) return -1;
    if (setuid(uid) != 0 || seteuid(uid) != 0) return -1;
    if (setuid(0) == 0 || seteuid(0) == 0) return -1;
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid) return -1;
    return 0;
}

int inf_sandbox(const char *profile, char *err, size_t errlen) {
    char *e = NULL;
    if (sandbox_init(profile, 0, &e) != 0) {
        if (err && errlen) strlcpy(err, e ? e : "sandbox_init failed", errlen);
        if (e) sandbox_free_error(e);
        return -1;
    }
    return 0;
}

// MARK: - Spawning

pid_t inf_spawn(const char *path, char *const argv[], const int *inherit, int ninherit, int *in_fd, int *out_fd,
                int merge_stderr) {
    posix_spawn_file_actions_t fa;
    posix_spawnattr_t attr;
    int pin[2] = {-1, -1}, pout[2] = {-1, -1};
    int tmp[16];
    pid_t pid = -1;
    if (ninherit < 0 || ninherit > 16) return -1;
    for (int i = 0; i < ninherit; i++)
        tmp[i] = -1;

    if (in_fd && pipe(pin) != 0) goto out;
    if (out_fd && pipe(pout) != 0) goto out;
    // Move inherited fds out of the way so dup2 onto 3, 4, ... cannot overwrite them.
    for (int i = 0; i < ninherit; i++) {
        tmp[i] = fcntl(inherit[i], F_DUPFD_CLOEXEC, 100);
        if (tmp[i] < 0) goto out;
    }
    posix_spawn_file_actions_init(&fa);
    posix_spawnattr_init(&attr);
    // Reset signals: the daemon ignores some, and children must stay stoppable.
    sigset_t all, none;
    sigfillset(&all);
    sigemptyset(&none);
    posix_spawnattr_setsigdefault(&attr, &all);
    posix_spawnattr_setsigmask(&attr, &none);
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK);
    if (in_fd)
        posix_spawn_file_actions_adddup2(&fa, pin[0], 0);
    else
        posix_spawn_file_actions_addopen(&fa, 0, "/dev/null", O_RDONLY, 0);
    if (out_fd) {
        posix_spawn_file_actions_adddup2(&fa, pout[1], 1);
        if (merge_stderr)
            posix_spawn_file_actions_adddup2(&fa, pout[1], 2);
        else
            posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    } else {
        posix_spawn_file_actions_addopen(&fa, 1, "/dev/null", O_WRONLY, 0);
        posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
    }
    for (int i = 0; i < ninherit; i++)
        posix_spawn_file_actions_adddup2(&fa, tmp[i], 3 + i);

    char *const envp[] = {"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", NULL};
    if (posix_spawn(&pid, path, &fa, &attr, argv, envp) != 0) pid = -1;
    posix_spawn_file_actions_destroy(&fa);
    posix_spawnattr_destroy(&attr);

out:
    for (int i = 0; i < ninherit; i++)
        if (tmp[i] >= 0) close(tmp[i]);
    if (pin[0] >= 0) close(pin[0]);
    if (pout[1] >= 0) close(pout[1]);
    if (pid < 0) {
        if (pin[1] >= 0) close(pin[1]);
        if (pout[0] >= 0) close(pout[0]);
        return -1;
    }
    if (in_fd) {
        fcntl(pin[1], F_SETFD, FD_CLOEXEC);
        *in_fd = pin[1];
    }
    if (out_fd) {
        fcntl(pout[0], F_SETFD, FD_CLOEXEC);
        *out_fd = pout[0];
    }
    return pid;
}

// MARK: - NetworkStatistics (private; resolved with dlsym, optional)

typedef void *NStatManagerRef;
typedef void *NStatSourceRef;
typedef NStatManagerRef (*fn_create_t)(CFAllocatorRef, dispatch_queue_t, void (^)(NStatSourceRef, void *));
typedef void (*fn_mgr_t)(NStatManagerRef);
typedef void (*fn_desc_block_t)(NStatSourceRef, void (^)(CFDictionaryRef));
typedef void (*fn_removed_block_t)(NStatSourceRef, void (^)(void));
typedef void (*fn_src_t)(NStatSourceRef);
typedef void (*fn_query_all_t)(NStatManagerRef, void (^)(void));

static NStatManagerRef g_mgr;
static fn_query_all_t g_query_counts;
static fn_query_all_t g_query_all;
static CFStringRef k_pid, k_local, k_remote, k_provider, k_tcpstate, k_rx, k_tx, k_iface, k_prov_tcp, k_prov_udp,
    k_procname, k_upid, k_uuid;

static CFStringRef key(void *lib, const char *name) {
    CFStringRef *p = dlsym(lib, name);
    return p ? *p : NULL;
}

static int sockaddr_to(const void *sa, size_t len, uint8_t *addr, uint16_t *port, uint8_t *family) {
    const struct sockaddr *s = sa;
    if (len >= sizeof(struct sockaddr_in) && s->sa_family == AF_INET) {
        const struct sockaddr_in *in = sa;
        memcpy(addr, &in->sin_addr, 4);
        *port = ntohs(in->sin_port);
        *family = 4;
        return 1;
    }
    if (len >= sizeof(struct sockaddr_in6) && s->sa_family == AF_INET6) {
        const struct sockaddr_in6 *in6 = sa;
        memcpy(addr, &in6->sin6_addr, 16);
        *port = ntohs(in6->sin6_port);
        *family = 6;
        return 1;
    }
    return 0;
}

static int32_t tcp_state(CFStringRef s) {
    if (!s || CFGetTypeID(s) != CFStringGetTypeID()) return -1;
    static const struct {
        const char *name;
        int32_t v;
    } map[] = {
        {"Closed", 0},   {"Listen", 1},  {"SynSent", 2}, {"SynReceived", 3}, {"Established", 4}, {"CloseWait", 5},
        {"FinWait1", 6}, {"Closing", 7}, {"LastAck", 8}, {"FinWait2", 9},    {"TimeWait", 10},
    };
    char buf[32];
    if (!CFStringGetCString(s, buf, sizeof(buf), kCFStringEncodingUTF8)) return -1;
    for (size_t i = 0; i < sizeof(map) / sizeof(map[0]); i++)
        if (strcmp(buf, map[i].name) == 0) return map[i].v;
    return -1;
}

static uint64_t num(CFDictionaryRef d, CFStringRef k) {
    if (!k) return 0;
    CFNumberRef n = CFDictionaryGetValue(d, k);
    int64_t v = 0;
    if (n && CFGetTypeID(n) == CFNumberGetTypeID()) CFNumberGetValue(n, kCFNumberSInt64Type, &v);
    return (uint64_t)v;
}

static int describe(CFDictionaryRef d, NStatSourceRef src, inf_socket_t *s) {
    memset(s, 0, sizeof(*s));
    s->source_id = (uint64_t)(uintptr_t)src;
    s->pid = (int32_t)num(d, k_pid);
    CFTypeRef prov = k_provider ? CFDictionaryGetValue(d, k_provider) : NULL;
    if (prov && k_prov_tcp && CFEqual(prov, k_prov_tcp))
        s->proto = 6;
    else if (prov && k_prov_udp && CFEqual(prov, k_prov_udp))
        s->proto = 17;
    else
        return 0;
    CFDataRef local = k_local ? CFDictionaryGetValue(d, k_local) : NULL;
    CFDataRef remote = k_remote ? CFDictionaryGetValue(d, k_remote) : NULL;
    if (!remote || CFGetTypeID(remote) != CFDataGetTypeID()) return 0;
    uint8_t fam = 0, lfam = 0;
    if (!sockaddr_to(CFDataGetBytePtr(remote), (size_t)CFDataGetLength(remote), s->remote, &s->rport, &fam)) return 0;
    if (local && CFGetTypeID(local) == CFDataGetTypeID())
        sockaddr_to(CFDataGetBytePtr(local), (size_t)CFDataGetLength(local), s->local, &s->lport, &lfam);
    s->family = fam;
    s->tcp_state = s->proto == 6 ? tcp_state(k_tcpstate ? CFDictionaryGetValue(d, k_tcpstate) : NULL) : -1;
    s->rx_bytes = num(d, k_rx);
    s->tx_bytes = num(d, k_tx);
    unsigned idx = (unsigned)num(d, k_iface);
    if (idx) if_indextoname(idx, s->ifname);
    CFStringRef name = k_procname ? CFDictionaryGetValue(d, k_procname) : NULL;
    if (name && CFGetTypeID(name) == CFStringGetTypeID())
        CFStringGetCString(name, s->procname, sizeof(s->procname), kCFStringEncodingUTF8);
    s->upid = num(d, k_upid);
    CFTypeRef uuid = k_uuid ? CFDictionaryGetValue(d, k_uuid) : NULL;
    if (uuid && CFGetTypeID(uuid) == CFDataGetTypeID() && CFDataGetLength(uuid) == 16) {
        CFDataGetBytes(uuid, CFRangeMake(0, 16), s->uuid);
    } else if (uuid && CFGetTypeID(uuid) == CFUUIDGetTypeID()) {
        CFUUIDBytes b = CFUUIDGetUUIDBytes(uuid);
        memcpy(s->uuid, &b, 16);
    }
    return 1;
}

int inf_nstat_start(void *ctx, inf_nstat_callback cb) {
    void *lib = dlopen("/System/Library/PrivateFrameworks/NetworkStatistics.framework/NetworkStatistics", RTLD_LAZY);
    if (!lib) return -1;
    fn_create_t create = (fn_create_t)dlsym(lib, "NStatManagerCreate");
    fn_mgr_t add_tcp = (fn_mgr_t)dlsym(lib, "NStatManagerAddAllTCP");
    fn_mgr_t add_udp = (fn_mgr_t)dlsym(lib, "NStatManagerAddAllUDP");
    fn_desc_block_t set_desc = (fn_desc_block_t)dlsym(lib, "NStatSourceSetDescriptionBlock");
    fn_removed_block_t set_removed = (fn_removed_block_t)dlsym(lib, "NStatSourceSetRemovedBlock");
    fn_src_t query_desc = (fn_src_t)dlsym(lib, "NStatSourceQueryDescription");
    g_query_all = (fn_query_all_t)dlsym(lib, "NStatManagerQueryAllSourcesDescriptions");
    g_query_counts = (fn_query_all_t)dlsym(lib, "NStatManagerQueryAllSources"); // may be missing
    k_pid = key(lib, "kNStatSrcKeyPID");
    k_local = key(lib, "kNStatSrcKeyLocal");
    k_remote = key(lib, "kNStatSrcKeyRemote");
    k_provider = key(lib, "kNStatSrcKeyProvider");
    k_tcpstate = key(lib, "kNStatSrcKeyTCPState");
    k_rx = key(lib, "kNStatSrcKeyRxBytes");
    k_tx = key(lib, "kNStatSrcKeyTxBytes");
    k_iface = key(lib, "kNStatSrcKeyInterface");
    k_prov_tcp = key(lib, "kNStatProviderTCP");
    k_prov_udp = key(lib, "kNStatProviderUDP");
    k_procname = key(lib, "kNStatSrcKeyProcessName");
    k_upid = key(lib, "kNStatSrcKeyUPID");
    k_uuid = key(lib, "kNStatSrcKeyUUID");
    if (!create || !add_tcp || !add_udp || !set_desc || !set_removed || !query_desc || !g_query_all || !k_pid ||
        !k_remote || !k_provider || !k_prov_tcp || !k_prov_udp)
        return -1;

    dispatch_queue_t q = dispatch_queue_create("informant.nstat", DISPATCH_QUEUE_SERIAL);
    g_mgr = create(kCFAllocatorDefault, q, ^(NStatSourceRef src, void *unused) {
      (void)unused;
      // New sources usually have no remote address yet (they appear before
      // connect). Query again shortly so short connections are not missed.
      // All of this runs on the serial queue `q`.
      struct watch {
          int removed;
          int pending;
      };
      static const int64_t delays_ms[] = {20, 100, 400, 1200};
      enum { ndelays = sizeof(delays_ms) / sizeof(delays_ms[0]) };
      struct watch *w = calloc(1, sizeof(*w));
      if (!w) return;
      w->pending = ndelays;
      set_desc(src, ^(CFDictionaryRef d) {
        inf_socket_t s;
        if (d && describe(d, src, &s)) cb(ctx, &s, 0);
      });
      set_removed(src, ^{
        inf_socket_t s;
        memset(&s, 0, sizeof(s));
        s.source_id = (uint64_t)(uintptr_t)src;
        cb(ctx, &s, 1);
        w->removed = 1;
        if (w->pending == 0) free(w);
      });
      query_desc(src);
      for (int i = 0; i < ndelays; i++) {
          dispatch_after(dispatch_time(DISPATCH_TIME_NOW, delays_ms[i] * NSEC_PER_MSEC), q, ^{
            if (!w->removed) query_desc(src);
            if (--w->pending == 0 && w->removed) free(w);
          });
      }
    });
    if (!g_mgr) return -1;
    add_tcp(g_mgr);
    add_udp(g_mgr);
    return 0;
}

void inf_nstat_refresh(void) {
    // A description holds the byte counts that macOS sent last. Without asking
    // for them, they can stay at zero until the connection closes.
    if (g_mgr && g_query_counts)
        g_query_counts(g_mgr, ^{
                       });
    if (g_mgr && g_query_all)
        g_query_all(g_mgr, ^{
                    });
}

#pragma clang diagnostic pop

#else // !__APPLE__: stubs so the package builds on Linux.

int inf_list_sockets(inf_socket_t *out, int max) {
    (void)out;
    (void)max;
    return -1;
}
int inf_proc_path(int32_t pid, char *buf, uint32_t len) {
    (void)pid;
    (void)buf;
    (void)len;
    return -1;
}
uint64_t inf_proc_start_usec(int32_t pid) {
    (void)pid;
    return 0;
}
int inf_proc_unique(int32_t pid, uint64_t *upid, uint8_t uuid[16]) {
    (void)pid;
    (void)upid;
    (void)uuid;
    return 0;
}
int inf_bpf_open_dns(const char *ifname, int *l, int *b) {
    (void)ifname;
    (void)l;
    (void)b;
    return -1;
}
int inf_bpf_try_reconfigure(int fd, const char *ifname) {
    (void)fd;
    (void)ifname;
    return -1;
}
int inf_drop_privileges(void) {
    return -1;
}
int inf_sandbox(const char *profile, char *err, size_t errlen) {
    (void)profile;
    (void)err;
    (void)errlen;
    return -1;
}
pid_t inf_spawn(const char *path, char *const argv[], const int *inherit, int ninherit, int *in_fd, int *out_fd,
                int merge_stderr) {
    (void)path;
    (void)argv;
    (void)inherit;
    (void)ninherit;
    (void)in_fd;
    (void)out_fd;
    (void)merge_stderr;
    return -1;
}
int inf_nstat_start(void *ctx, inf_nstat_callback cb) {
    (void)ctx;
    (void)cb;
    return -1;
}
void inf_nstat_refresh(void) {}

#endif
