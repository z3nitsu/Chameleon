// SPDX-License-Identifier: GPL-3.0-or-later
// Guest diagnostics supplement independent host admission of this diskless VM.
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/rtnetlink.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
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

static void launch(int out, int failure)
{
    char *const argv[] = {"/application", NULL};
    char *const env[] = {"LANG=C", NULL};
    int input = open("/dev/null", O_RDONLY | O_NOFOLLOW);
    if (input >= 0 && dup2(input, 0) == 0 && dup2(out, 1) == 1 &&
        dup2(out, 2) == 2 && close(input) == 0 &&
        !limit(RLIMIT_CORE, 0) && !limit(RLIMIT_FSIZE, 0) &&
        !limit(RLIMIT_AS, 64 * 1024 * 1024) && !limit(RLIMIT_CPU, 4) &&
        !limit(RLIMIT_NOFILE, 16) && !limit(RLIMIT_NPROC, 1) &&
        !setgroups(0, NULL) && !setresgid(65534, 65534, 65534) &&
        !setresuid(65534, 65534, 65534) &&
        !prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        execve(argv[0], argv, env);
    int error = errno;
    if (write(failure, &error, sizeof error) != sizeof error)
        _exit(126);
    _exit(127);
}

static int64_t milliseconds(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static void supervise(void)
{
    int data[2], failure[2], status;
    if (pipe2(data, O_CLOEXEC) || pipe2(failure, O_CLOEXEC) ||
        fcntl(data[0], F_SETFL, O_NONBLOCK) < 0)
        return;
    int64_t start = milliseconds();
    if (start < 0)
        return;
    pid_t child = fork();
    if (child < 0)
        return;
    if (!child)
        launch(data[1], failure[1]);

    struct pollfd stream = {data[0], POLLIN, 0};
    if (close(data[1]) || close(failure[1]))
        goto stop;
    for (;;) {
        int64_t now = milliseconds();
        if (now < start)
            goto stop;
        if (now - start >= 3000) {
            kind = "timeout";
            code = 0;
            goto stop;
        }
        if (stream.fd >= 0) {
            unsigned char extra;
            size_t space = sizeof output - used;
            ssize_t n = read(stream.fd, space ? output + used : &extra, space ? space : 1);
            if (n > 0) {
                if (!space) {
                    code = EOVERFLOW;
                    goto stop;
                }
                used += (size_t)n;
                continue;
            }
            if (!n)
                stream.fd = -1;
            else if (errno != EAGAIN)
                goto stop;
        }
        if (stream.fd < 0) {
            pid_t done = waitpid(child, &status, WNOHANG);
            if (done < 0)
                return;
            if (done == child)
                break;
        }
        if (poll(&stream, 1, 10) < 0)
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
    return;

stop:
    if ((kill(child, SIGKILL) && errno != ESRCH) || waitpid(child, &status, 0) != child) {
        kind = "error";
        code = EIO;
    }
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

static void report(void)
{
    static const char hex[] = "0123456789abcdef";
    char line[sizeof output * 2 + 80];
    int n = snprintf(line, sizeof line, "CHAMELEON RESULT %s %d ", kind, code);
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
    if (send_line(line) && send_line("CHAMELEON END 1\n"))
        tcdrain(1);
}

int main(void)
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
    if (!preflight()) {
        if (send_line("CHAMELEON REFUSED 1\n"))
            tcdrain(1);
        goto poweroff;
    }
    if (!send_line("CHAMELEON READY 1\n"))
        goto poweroff;
    supervise();
    report();

poweroff:
    reboot(RB_POWER_OFF);
    for (;;)
        pause();
}
