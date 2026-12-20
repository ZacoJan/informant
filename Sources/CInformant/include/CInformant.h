#ifndef CINFORMANT_H
#define CINFORMANT_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/// One TCP/UDP socket as seen through libproc or NetworkStatistics. The remote
/// side is zero while it is not connected.
typedef struct {
    int32_t pid;
    uint8_t proto;  // 6 = TCP, 17 = UDP
    uint8_t family; // 4 or 6
    uint8_t local[16];
    uint16_t lport;
    uint8_t remote[16];
    uint16_t rport;
    int32_t tcp_state; // TSI_S_* value, -1 for UDP
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    char ifname[16];
    uint64_t source_id; // NetworkStatistics source id (0 for libproc)
    char procname[64];  // process name, for when the process has already exited
    uint64_t upid;      // unique id of the process that made the socket (0 if unknown)
    uint8_t uuid[16];   // its program's UUID when it made the socket (zero if unknown)
} inf_socket_t;

/// Lists connected sockets of all processes (needs root).
/// Returns the number written to `out`, or -1 on error.
int inf_list_sockets(inf_socket_t *out, int max);

/// Executable path of a process. Returns its length, or 0 or less on failure.
int inf_proc_path(int32_t pid, char *buf, uint32_t len);

/// Process start time in microseconds since 1970, or 0 on failure.
uint64_t inf_proc_start_usec(int32_t pid);

/// The unique id of the process with this pid now, never reused, and its program's UUID,
/// which changes when it runs another program. Returns 0 on failure.
int inf_proc_unique(int32_t pid, uint64_t *upid, uint8_t uuid[16]);

/// Opens a BPF device on `ifname` that passes only DNS (UDP port 53) packets.
/// Returns the fd, or -1. Also returns the link-header length and read buffer size.
int inf_bpf_open_dns(const char *ifname, int *link_header_len, int *buffer_len);

/// Tries to move a BPF fd to another interface (used by the DNS helper's
/// sandbox self-test). Returns 0 on success, otherwise the errno.
int inf_bpf_try_reconfigure(int fd, const char *ifname);

/// Switches to the `nobody` user and group for good. Returns 0 on success.
int inf_drop_privileges(void);

/// Applies a sandbox profile to this process. Returns 0 on success.
int inf_sandbox(const char *profile, char *err, size_t errlen);

/// Receives decompressed data piece by piece.
typedef void (*inf_chunk_callback)(void *ctx, const uint8_t *data, size_t len);

/// Decompresses gzip data, passing on at most `max_out` bytes. Returns the
/// total size, or -1 if the data is damaged, incomplete or larger than that.
int64_t inf_gunzip(const uint8_t *data, size_t len, size_t max_out, void *ctx, inf_chunk_callback cb);

/// Starts a program with default signal handling. Only the listed fds are
/// inherited (as 3, 4, ...). stdin and stdout are pipes when `in_fd` and
/// `out_fd` are given, otherwise /dev/null. stderr goes to stdout when
/// `merge_stderr` is set, otherwise to /dev/null. Returns the pid, or -1.
pid_t inf_spawn(const char *path, char *const argv[], const int *inherit, int ninherit, int *in_fd, int *out_fd,
                int merge_stderr);

/// NetworkStatistics (private framework, resolved at runtime).
typedef void (*inf_nstat_callback)(void *ctx, const inf_socket_t *sock, int removed);
/// Returns 0 if the framework is available and monitoring started.
int inf_nstat_start(void *ctx, inf_nstat_callback cb);
/// Requests fresh state and byte counts for all sockets.
void inf_nstat_refresh(void);

#endif
