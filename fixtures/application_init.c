// SPDX-License-Identifier: GPL-3.0-or-later
// Guest diagnostics supplement independent host admission of this diskless VM.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <inttypes.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static unsigned char output[4096];
static size_t used;
static const char *kind = "error";
static int code = EIO;
static const char hex[] = "0123456789abcdef";
static int watch_fd, watch_id, partial;
static char files[16][192];
static size_t file_count;
static int64_t start, finish;
static pid_t child;
static struct rusage usage;

#include "application_fork.h"

static int loopback_only(void)
{
    DIR *dir = opendir("/sys/class/net");
    if (!dir)
        return 0;
    int count = 0;
    errno = 0;
    struct dirent *entry;
    while ((entry = readdir(dir))) {
        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, ".."))
            continue;
        if (strcmp(name, "lo"))
            break;
        count++;
    }
    int ok = !entry && !errno && count == 1;
    return closedir(dir) == 0 && ok;
}

static int mounts_ok(void)
{
    FILE *file = fopen("/proc/self/mountinfo", "r");
    if (!file)
        return 0;
    char line[1024], path[64], type[32];
    int root = 0, proc = 0, sys = 0;
    while (fgets(line, sizeof line, file)) {
        // Require no optional propagation fields, including shared and master.
        if (!strchr(line, '\n') ||
            sscanf(line, "%*s %*s %*s / %63s %*s - %31s", path, type) != 2)
            break;
        if (!strcmp(path, "/") && (!strcmp(type, "rootfs") ||
            !strcmp(type, "ramfs") || !strcmp(type, "tmpfs")))
            root++;
        else if (!strcmp(path, "/sys") && !strcmp(type, "sysfs"))
            sys++;
        else if (!strcmp(path, "/proc") && !strcmp(type, "proc"))
            proc++;
        else
            break;
    }
    int ok = feof(file) && !ferror(file) && root == 1 && sys == 1 && proc == 1;
    return fclose(file) == 0 && ok;
}

// A legacy /proc/net/route read can return zero bytes without even a header.
// Require a complete kernel route dump across all IPv4 routing tables.
static int no_ipv4_routes(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return 0;
    struct {
        struct nlmsghdr header;
        struct rtmsg route;
    } request = {
        .header = {.nlmsg_len = sizeof request, .nlmsg_type = RTM_GETROUTE,
                   .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = 1},
        .route = {.rtm_family = AF_INET}
    };
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    int ok = sendto(fd, &request, sizeof request, 0, (struct sockaddr *)&kernel,
                    sizeof kernel) == sizeof request;
    struct pollfd stream = {fd, POLLIN, 0};
    if (ok && poll(&stream, 1, 500) == 1) {
        struct {
            struct nlmsghdr header;
            int status;
        } reply;
        socklen_t length = sizeof kernel;
        ssize_t n = recvfrom(fd, &reply, sizeof reply, MSG_TRUNC | MSG_DONTWAIT,
                             (struct sockaddr *)&kernel, &length);
        ok = n == sizeof reply && length == sizeof kernel && kernel.nl_pid == 0 &&
             reply.header.nlmsg_len == sizeof reply && reply.header.nlmsg_seq == 1 &&
             reply.header.nlmsg_type == NLMSG_DONE && !(reply.header.nlmsg_flags & NLM_F_DUMP_INTR) &&
             reply.status == 0;
    } else {
        ok = 0;
    }
    return close(fd) == 0 && ok;
}

static int empty_table(const char *path, int ipv6)
{
    FILE *file = fopen(path, "r");
    if (!file)
        return 0;
    char line[512];
    int ok = 1;
    while (ok && fgets(line, sizeof line, file)) {
        // Linux exposes its IPv6 unreachable default sentinels even with lo down.
        static const char prefix[] =
            "00000000000000000000000000000000 00 "
            "00000000000000000000000000000000 00 "
            "00000000000000000000000000000000 ";
        unsigned int flags;
        char iface[16], extra;
        ok = ipv6 && strchr(line, '\n') && !strncmp(line, prefix, sizeof prefix - 1) &&
             sscanf(line + sizeof prefix - 1, "%*x %*x %*x %x %15s %c",
                    &flags, iface, &extra) == 2 &&
             flags == 0x00200200 && !strcmp(iface, "lo");
    }
    ok = ok && feof(file) && !ferror(file);
    return fclose(file) == 0 && ok;
}

static int preflight(void)
{
    struct stat st;
    if (lstat("/dev/null", &st) || !S_ISCHR(st.st_mode) ||
        st.st_rdev != makedev(1, 3))
        return 0;
    unsigned long flags = MS_RDONLY | MS_NOSUID | MS_NODEV | MS_NOEXEC;
    if (mount("proc", "/proc", "proc", flags, NULL))
        return 0;
    int ok = mount("sysfs", "/sys", "sysfs", flags, NULL) == 0;
    if (ok) {
        ok = mounts_ok() && loopback_only() && no_ipv4_routes() &&
             empty_table("/proc/net/if_inet6", 0) &&
             empty_table("/proc/net/ipv6_route", 1);
        if (umount("/sys"))
            ok = 0;
    }
    return umount("/proc") == 0 && ok;
}

static int limit(int resource, rlim_t value)
{
    struct rlimit bound = {value, value};
    return setrlimit(resource, &bound);
}

/* PID 1 keeps the validated bytes alive through fork and acknowledges exactly
 * the buffer used for execve. The extra array slots hold argv[0]/LANG and NULL. */
static unsigned char input_bytes[768];
static size_t input_size, stdin_size;
static rlim_t application_file_limit;
static int64_t application_wall_ns = 3000000000LL;
static char *application_argv[10] = {"/application"};
static char *application_env[5] = {"LANG=C"};

static int parse_inputs(size_t size, int version, int extended)
{
    static const char *const magic[] = {"CHI1", "CHI2", "CHI3", "CHI4"};
    static const char *const timed_magic[] = {"CHT1", "CHT2", "CHT3", "CHT4"};
    size_t pos = extended ? 5 : 4;
    if (version < 1 || version > 4 || size < pos + 2 || size > sizeof input_bytes ||
        memcmp(input_bytes, (extended ? timed_magic : magic)[version - 1], 4) ||
        (extended && input_bytes[4] != 10))
        return 0;
    unsigned args = input_bytes[pos], vars = input_bytes[pos + 1];
    pos += 2;
    if (args > 8 || vars > 3 || (version == 1 && !extended && !(args + vars)))
        return 0;
    if (version >= 3) {
        /* Only the fixed 16 KiB little-endian policy is supported. */
        if (size < pos + 4 || memcmp(input_bytes + pos, "\x00\x40\x00\x00", 4))
            return 0;
        pos += 4;
    }
    if (version == 4 && (pos >= size || input_bytes[pos++] != 1))
        return 0;
    for (unsigned i = 0; i < args + vars; i++) {
        size_t begin = pos;
        while (pos < size && input_bytes[pos]) {
            if (pos - begin >= 128 || input_bytes[pos] < 32 || input_bytes[pos] > 126)
                return 0;
            pos++;
        }
        if (pos == size)
            return 0;
        pos++;
        char *value = (char *)input_bytes + begin;
        if (i < args) {
            application_argv[i + 1] = value;
        } else {
            unsigned j = i - args;
            if ((strcmp(value, "LC_ALL=C") && strcmp(value, "TMPDIR=/tmp") && strcmp(value, "TZ=UTC0")) ||
                (j && strcmp(application_env[j], value) >= 0))
                return 0;
            application_env[j + 1] = value;
        }
    }
    application_argv[args + 1] = NULL;
    application_env[vars + 1] = NULL;
    stdin_size = 0;
    if (version == 1)
        return pos == size;
    if ((version == 2 && pos == size) || size - pos > 512)
        return 0;
    for (size_t i = pos; i < size; i++) {
        unsigned char c = input_bytes[i];
        if ((c < 32 || c > 126) && c != '\n' && c != '\r' && c != '\t')
            return 0;
    }
    stdin_size = size - pos;
    return 1;
}

static int read_inputs(const char *run_id, int version, int extended)
{
    if (strlen(run_id) != 32 || strspn(run_id, hex) != 32)
        return 0;
    int fd = open("/inputs.bin", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
    if (fd < 0)
        return 0;
    struct stat st;
    unsigned char extra;
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0400 &&
             st.st_uid == 0 && st.st_gid == 0 && st.st_nlink == 1 &&
             st.st_size >= 6 && st.st_size <= (off_t)sizeof input_bytes &&
             read(fd, input_bytes, (size_t)st.st_size) == st.st_size && read(fd, &extra, 1) == 0;
    if (close(fd) || !ok || !parse_inputs((size_t)st.st_size, version, extended))
        return 0;
    if (extended)
        application_wall_ns = 10000000000LL;
    application_file_limit = version >= 3 ? 16384 : 0;
    fork_mode = version == 4;
    input_size = (size_t)st.st_size;
    return 1;
}

static int setup_stdin(void)
{
    int input;
    if (stdin_size) {
        /* One write of at most 512 bytes fits in an empty Linux pipe. Only
         * this child owns the writer, so the application sees EOF immediately
         * after consuming the reviewed text. */
        int ends[2];
        if (pipe2(ends, O_CLOEXEC))
            return 0;
        ssize_t n = write(ends[1], input_bytes + (input_size - stdin_size), stdin_size);
        int error = n < 0 ? errno : (n == (ssize_t)stdin_size ? 0 : EIO);
        if (close(ends[1]) && !error)
            error = errno;
        if (error) {
            close(ends[0]);
            errno = error;
            return 0;
        }
        input = ends[0];
    } else {
        input = open("/dev/null", O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (input < 0)
            return 0;
    }
    if (dup2(input, 0) != 0) {
        int error = errno;
        close(input);
        errno = error;
        return 0;
    }
    return close(input) == 0;
}

static void launch(int out, int failure)
{
    if (setup_stdin() && dup2(out, 1) == 1 && dup2(out, 2) == 2 &&
        !limit(RLIMIT_CORE, 0) && !limit(RLIMIT_FSIZE, application_file_limit) &&
        !limit(RLIMIT_AS, 64 * 1024 * 1024) && !limit(RLIMIT_CPU, 4) &&
        !limit(RLIMIT_NOFILE, 16) && !limit(RLIMIT_NPROC, fork_mode ? 2 : 1) &&
        !setgroups(0, NULL) && !setresgid(65534, 65534, 65534) &&
        !setresuid(65534, 65534, 65534) &&
        !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) && (!fork_mode || trace_workload()))
        execve(application_argv[0], application_argv, application_env);
    int error = errno;
    if (write(failure, &error, sizeof error) != sizeof error)
        _exit(126);
    _exit(127);
}

static int directory_matches(const char *path, mode_t mode, uid_t uid, gid_t gid)
{
    struct stat st;
    return !lstat(path, &st) && S_ISDIR(st.st_mode) && (st.st_mode & 07777) == mode &&
           st.st_uid == uid && st.st_gid == gid;
}

static int scratch_ready(void)
{
    if (mount("tmpfs", "/tmp", "tmpfs", MS_NOSUID | MS_NODEV | MS_NOEXEC,
              "size=256k,nr_inodes=32,mode=0700,uid=65534,gid=65534"))
        return 0;
    if (application_file_limit && (chmod("/", 0755) || !directory_matches("/", 0755, 0, 0) ||
                                   !directory_matches("/tmp", 0700, 65534, 65534)))
        return 0;
    watch_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (watch_fd < 0)
        return 0;
    watch_id = inotify_add_watch(watch_fd, "/tmp", IN_ONLYDIR | IN_DONT_FOLLOW |
        IN_CREATE | IN_MODIFY | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO);
    return watch_id >= 0;
}

static int64_t nanoseconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return -1;
    return (int64_t)now.tv_sec * 1000000000 + now.tv_nsec;
}

#include "application_services.h"
#include "application_shared.h"
#include "application_netem.h"

static int packets_enabled, load_scheduler;
static unsigned delay_ms, loss_percent, loss_seed;

static int packet_number(const char *arg, unsigned *dest)
{
    if (!*arg || (*arg == '0' && arg[1]))
        return 0;
    uint64_t n = 0;
    for (; *arg; arg++) {
        if (*arg < '0' || *arg > '9')
            return 0;
        n = n * 10 + (*arg - '0');
        if (n > UINT32_MAX)
            return 0;
    }
    *dest = (unsigned)n;
    return 1;
}

static int packet_arguments(char **argv)
{
    load_scheduler = !strcmp(argv[5], "module");
    return (load_scheduler || !strcmp(argv[5], "builtin")) &&
           packet_number(argv[2], &delay_ms) && packet_number(argv[3], &loss_percent) &&
           packet_number(argv[4], &loss_seed) && (loss_percent || loss_seed == 1);
}

static const char *world;
static int shared;
static pid_t server;
static int service_pipe, stop_pipe;
static char exchanges[2048];

// Ask the guest kernel for a route without sending any packet.
static int unreachable(const struct sockaddr *addr, socklen_t length)
{
    int fd = socket(addr->sa_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return 0;
    int denied = connect(fd, addr, length) < 0 && errno == ENETUNREACH;
    return close(fd) == 0 && denied;
}

static int start_services(void)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct ifreq lo = {.ifr_name = "lo"};
    if (fd < 0 || ioctl(fd, SIOCGIFFLAGS, &lo) ||
        !(lo.ifr_flags & IFF_LOOPBACK) || (lo.ifr_flags & IFF_UP))
        return 0;
    lo.ifr_flags |= IFF_UP;
    if (ioctl(fd, SIOCSIFFLAGS, &lo) || close(fd))
        return 0;
    struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_port = htons(80),
                             .sin_addr.s_addr = htonl(0xc0000201)};
    struct sockaddr_in6 v6 = {.sin6_family = AF_INET6, .sin6_port = htons(80),
                              .sin6_addr.s6_addr = {0x20, 1, 0x0d, 0xb8, [15] = 1}};
    int channel[2], stop[2];
    if (!unreachable((struct sockaddr *)&v4, sizeof v4) ||
        !unreachable((struct sockaddr *)&v6, sizeof v6) ||
        (packets_enabled && !packet_setup(delay_ms, loss_percent, loss_seed, load_scheduler)) ||
        (shared ? shared_bind() : services_bind()) ||
        pipe2(channel, O_NONBLOCK | O_CLOEXEC) || pipe2(stop, O_CLOEXEC) ||
        fcntl(channel[1], F_GETPIPE_SZ) < (int)sizeof exchanges)
        return 0;
    server = fork();
    if (server < 0)
        return 0;
    if (!server) {
        int null = open("/dev/null", O_RDWR | O_NOFOLLOW);
        if (null < 0 || close(channel[0]) || close(stop[1]) || dup2(null, 0) || dup2(null, 1) != 1 ||
            dup2(null, 2) != 2 || close(null) || limit(RLIMIT_CORE, 0) ||
            limit(RLIMIT_AS, 32 * 1024 * 1024) || limit(RLIMIT_CPU, 4) ||
            limit(RLIMIT_FSIZE, 0) || limit(RLIMIT_NOFILE, 16) || limit(RLIMIT_NPROC, 1) ||
            setgroups(0, NULL) || setresgid(65533, 65533, 65533) ||
            setresuid(65533, 65533, 65533) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
            write(channel[1], "R", 1) != 1)
            _exit(1);
        if (shared)
            _exit(shared_loop(stop[0]) ? 1 : 0);
        services_loop(channel[1], stop[0], !strcmp(world, "broken-internet"));
        _exit(0);
    }
    shared_close();
    service_pipe = channel[0];
    stop_pipe = stop[1];
    struct pollfd ready = {service_pipe, POLLIN, 0};
    char byte;
    return !close(channel[1]) && !close(stop[0]) && poll(&ready, 1, 500) == 1 && ready.revents == POLLIN &&
           read(service_pipe, &byte, 1) == 1 && byte == 'R';
}

static int finish_services(void)
{
    int status;
    struct pollfd done = {service_pipe, 0, 0};
    if (close(stop_pipe) || poll(&done, 1, 500) != 1 || done.revents != POLLHUP ||
        waitpid(server, &status, 0) != server || !WIFEXITED(status) || WEXITSTATUS(status))
        return 0;
    ssize_t n = read(service_pipe, exchanges, sizeof exchanges);
    char extra;
    if (n < 0 || n == sizeof exchanges || memchr(exchanges, 0, (size_t)n) ||
        read(service_pipe, &extra, 1) != 0 || close(service_pipe))
        return 0;
    // The final exchange may be recorded after the application closes its sockets.
    finish = nanoseconds();
    return 1;
}

static int record_file(const struct inotify_event *event)
{
    if (file_count == sizeof files / sizeof files[0] || event->wd != watch_id)
        return 0;
    const char *action;
    switch (event->mask) {
    case IN_CREATE:
    case IN_MOVED_TO: action = "create"; break;
    case IN_MODIFY: action = "modify"; break;
    case IN_DELETE:
    case IN_MOVED_FROM: action = "delete"; break;
    default: return 0; // Includes IN_ISDIR and unexpected watch changes.
    }
    size_t len = strnlen(event->name, event->len);
    if (!len || len > 64 || len == event->len ||
        !strcmp(event->name, ".") || !strcmp(event->name, "..") ||
        strspn(event->name, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-") != len)
        return 0;
    char name[129];
    for (size_t i = 0; i < len; i++) {
        unsigned char c = event->name[i];
        name[2 * i] = hex[c >> 4];
        name[2 * i + 1] = hex[c & 15];
    }
    name[2 * len] = '\0';
    int64_t now = nanoseconds();
    if (now < start)
        return 0;
    int n = snprintf(files[file_count], sizeof files[0],
                     "CHAMELEON FILE %s %" PRId64 " %s\n", action, now, name);
    if (n <= 0 || (size_t)n >= sizeof files[0])
        return 0;
    file_count++;
    return 1;
}

// Keep only a bounded prefix. Even a continuous writer cannot delay the deadline.
static void drain_files(void)
{
    while (!partial) {
        _Alignas(struct inotify_event) unsigned char buffer[4096];
        ssize_t n = read(watch_fd, buffer, sizeof buffer);
        if (n < 0 && errno == EAGAIN)
            return;
        if (n <= 0) {
            partial = 1;
            return;
        }
        size_t offset = 0;
        while (offset < (size_t)n) {
            const struct inotify_event *event = (const void *)(buffer + offset);
            size_t left = (size_t)n - offset;
            if (left < sizeof *event || event->len > left - sizeof *event ||
                event->len % _Alignof(struct inotify_event) || !record_file(event)) {
                partial = 1;
                return;
            }
            offset += sizeof *event + event->len;
        }
    }
}

static void supervise(void)
{
    int data[2], failure[2], status;
    if (pipe2(data, O_CLOEXEC) || pipe2(failure, O_CLOEXEC) ||
        fcntl(data[0], F_SETFL, O_NONBLOCK) < 0)
        return;
    start = nanoseconds();
    if (start < 0)
        return;
    child = fork();
    if (child < 0)
        return;
    if (!child)
        launch(data[1], failure[1]);

    struct pollfd streams[] = {{data[0], POLLIN, 0}, {watch_fd, POLLIN, 0}};
    if (close(data[1]) || close(failure[1]))
        goto stop;
    for (;;) {
        int64_t now = nanoseconds();
        if (now < start)
            goto stop;
        if (now - start >= application_wall_ns) {
            kind = "timeout";
            code = 0;
            goto stop;
        }
        drain_files();
        if (fork_mode && !observe_workload(&status))
            goto stop;
        if (streams[0].fd >= 0) {
            unsigned char extra;
            size_t space = sizeof output - used;
            ssize_t n = read(streams[0].fd, space ? output + used : &extra, space ? space : 1);
            if (n > 0) {
                if (!space) {
                    code = EOVERFLOW;
                    goto stop;
                }
                used += (size_t)n;
                continue;
            }
            if (!n)
                streams[0].fd = -1;
            else if (errno != EAGAIN)
                goto stop;
        }
        if (fork_mode) {
            if (observed.root_done && streams[0].fd < 0)
                break;
        } else if (streams[0].fd < 0) {
            pid_t done = wait4(child, &status, WNOHANG, &usage);
            if (done < 0)
                return;
            if (done == child)
                break;
        }
        if (poll(streams, partial ? 1 : 2, 10) < 0)
            goto stop;
    }

    int error;
    ssize_t n = read(failure[0], &error, sizeof error);
    if (n == sizeof error && error > 0)
        code = error;
    else if (!n && WIFEXITED(status)) {
        kind = "exit";
        code = WEXITSTATUS(status);
    } else if (!n && WIFSIGNALED(status)) {
        kind = "signal";
        code = WTERMSIG(status);
    }
    goto reaped;

stop:
    // On an ambiguous process tree, retain the partial records and power off
    // the entire diskless guest. Never signal a cached or reaped descendant.
    if (fork_mode) {
        drain_files();
        partial = 1;
        return;
    }
    if ((kill(child, SIGKILL) && errno != ESRCH) ||
        wait4(child, &status, 0, &usage) != child)
        return;

reaped:
    drain_files();
    if (!strcmp(kind, "error") || !strcmp(kind, "timeout"))
        partial = 1;
    finish = nanoseconds();
}

static int send_line(const char *line)
{
    size_t remaining = strlen(line);
    while (remaining) {
        ssize_t n = write(1, line, remaining);
        if (n <= 0)
            return 0;
        remaining -= (size_t)n;
        line += n;
    }
    return 1;
}

static int inputs_ready(const char *run_id)
{
    char encoded[2 * sizeof input_bytes + 2];
    for (size_t i = 0; i < input_size; i++) {
        encoded[2 * i] = hex[input_bytes[i] >> 4];
        encoded[2 * i + 1] = hex[input_bytes[i] & 15];
    }
    encoded[2 * input_size] = '\n';
    encoded[2 * input_size + 1] = '\0';
    return send_line(fork_mode ? "CHAMELEON READY 7 blackout " : "CHAMELEON READY 6 blackout ") && send_line(run_id) &&
           send_line(" ") && send_line(encoded);
}

static int report_fork(void)
{
    if (!observed.pid)
        return 1;
    char line[128];
    int n = snprintf(line, sizeof line, "CHAMELEON FORK %d %d %" PRId64 "\n",
                     child, observed.pid, observed.started);
    if (n <= 0 || (size_t)n >= sizeof line || !send_line(line))
        return 0;
    if (!observed.ended)
        return 1;
    int exited = WIFEXITED(observed.status);
    n = snprintf(line, sizeof line, "CHAMELEON REAP %d %" PRId64 " %s %d\n",
                 observed.pid, observed.ended, exited ? "exit" : "signal",
                 exited ? WEXITSTATUS(observed.status) : WTERMSIG(observed.status));
    return n > 0 && (size_t)n < sizeof line && send_line(line);
}

static void report(void)
{
    if (child <= 0 || (!fork_mode && (finish <= 0 || finish < start)))
        return;
    char line[sizeof output * 2 + 80];
    int n = snprintf(line, sizeof line, "CHAMELEON START %d %" PRId64 "\n", child, start);
    if (n <= 0 || n > 64 || !send_line(line))
        return;
    for (size_t i = 0; i < file_count; i++)
        if (!send_line(files[i]))
            return;
    if (fork_mode) {
        if (!report_fork())
            return;
        if (!observed.root_done || finish <= 0 || finish < start) {
            if (send_line("CHAMELEON INCOMPLETE 7\n"))
                tcdrain(1);
            return;
        }
        if (!send_line(observed.pid ? "CHAMELEON FORKS 1\n" : "CHAMELEON FORKS 0\n"))
            return;
    }
    if (world && (!send_line(shared ? "CHAMELEON NETWORK shared\n" :
                             server ? "CHAMELEON NETWORK enabled\n" : "CHAMELEON NETWORK disabled\n") ||
                  !send_line(exchanges)))
        return;
    if (packets_enabled) {
        unsigned sent, dropped, queued;
        if (!packet_finish(&sent, &dropped, &queued))
            return;
        n = snprintf(line, sizeof line, "CHAMELEON NETEM lo 1: 128 %u %u %u %u %u %u\n",
                     delay_ms, loss_percent, loss_seed, sent, dropped, queued);
        if (n <= 0 || n > 128 || !send_line(line))
            return;
    }
    int64_t cpu = (usage.ru_utime.tv_sec + usage.ru_stime.tv_sec) * 1000000000LL +
                  (usage.ru_utime.tv_usec + usage.ru_stime.tv_usec) * 1000LL;
    int64_t rss = (int64_t)usage.ru_maxrss * 1024;
    n = snprintf(line, sizeof line, "CHAMELEON EXIT %" PRId64 " %" PRId64 " %" PRId64 " %s\n",
                 finish, cpu, rss, partial ? "partial" : "complete");
    if (n <= 0 || n > 128 || !send_line(line))
        return;
    n = snprintf(line, sizeof line, "CHAMELEON RESULT %s %d ", kind, code);
    if (n <= 0 || n > 64)
        return;
    for (size_t i = 0; i < used; i++) {
        line[n++] = hex[output[i] >> 4];
        line[n++] = hex[output[i] & 15];
    }
    if (!used)
        line[n++] = '-';
    line[n++] = '\n';
    line[n] = '\0';
    if (send_line(line) && send_line(fork_mode ? "CHAMELEON END 7\n" : input_size ? "CHAMELEON END 6\n" :
                                    packets_enabled ? "CHAMELEON END 5\n" : shared ? "CHAMELEON END 4\n" :
                                    world ? "CHAMELEON END 3\n" : "CHAMELEON END 2\n"))
        tcdrain(1);
}

int main(int argc, char **argv)
{
    if (getpid() != 1 || getuid() != 0)
        return 1;
    umask(077);
    int console = open("/dev/console", O_WRONLY | O_NOCTTY | O_NOFOLLOW);
    struct stat st;
    struct termios term;
    if (console < 0 || fstat(console, &st) || !S_ISCHR(st.st_mode) ||
        st.st_rdev != makedev(5, 1) || st.st_uid != 0 || (st.st_mode & 077) ||
        dup2(console, 0) != 0 || dup2(console, 1) != 1 || dup2(console, 2) != 2 ||
        syscall(SYS_close_range, 3U, ~0U, 0U) || tcgetattr(1, &term))
        goto poweroff;
    cfmakeraw(&term);
    if (tcsetattr(1, TCSANOW, &term))
        goto poweroff;
    if (argc >= 2)
        world = argv[1];
    packets_enabled = world && !strcmp(world, "packets");
    shared = packets_enabled || (world && !strcmp(world, "shared"));
    int inputs = 0;
    int extended = argc == 5 && !strcmp(argv[4], "10");
    if ((argc == 4 || extended) && !strcmp(world, "blackout"))
        inputs = !strcmp(argv[2], "inputs-v1") ? 1 : !strcmp(argv[2], "inputs-v2") ? 2 :
                 !strcmp(argv[2], "inputs-v3") ? 3 : !strcmp(argv[2], "inputs-v4") ? 4 : 0;
    if ((packets_enabled ? argc != 6 || !packet_arguments(argv) : argc > 2 && !inputs) ||
        (inputs ? !read_inputs(argv[3], inputs, extended) : !lstat("/inputs.bin", &st) || errno != ENOENT) ||
        (world && !shared && strcmp(world, "blackout") && strcmp(world, "ghost-internet") &&
                     strcmp(world, "broken-internet")) || !preflight() ||
        (world && strcmp(world, "blackout") && !start_services()) || !scratch_ready()) {
        if (send_line("CHAMELEON REFUSED 1\n"))
            tcdrain(1);
        goto poweroff;
    }
    if (input_size ? !inputs_ready(argv[3]) :
        world ? (!send_line(packets_enabled ? "CHAMELEON READY 5 " :
                            shared ? "CHAMELEON READY 4 " : "CHAMELEON READY 3 ") ||
                 !send_line(world) || !send_line("\n"))
              : !send_line("CHAMELEON READY 2\n"))
        goto poweroff;
    supervise();
    if (server && (finish <= 0 || !finish_services()))
        goto poweroff;
    report();

poweroff:
    reboot(RB_POWER_OFF);
    for (;;)
        pause();
}
