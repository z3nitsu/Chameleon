// SPDX-License-Identifier: GPL-3.0-or-later
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int child_work(void)
{
    static const char path[] = "/tmp/child.tmp";
    int fd = open(path, O_CREAT | O_EXCL | O_NOFOLLOW | O_WRONLY, 0600);
    if (fd < 0)
        return 8;
    ssize_t written = write(fd, "child", 5);
    int closed = close(fd);
    if (unlink(path) || closed || written != 5)
        return 9;
    return 7;
}

static int linger(void)
{
    if (close(STDIN_FILENO) || close(STDOUT_FILENO) || close(STDERR_FILENO))
        return 10;
    struct timespec delay = {.tv_sec = 1};
    while (nanosleep(&delay, &delay))
        if (errno != EINTR)
            return 11;
    return 0;
}

int main(int argc, char **argv)
{
    static const char message[] = "fork-ok\n";
    struct rlimit limit;
    struct stat root, tmp;
    if (getuid() != 65534 || geteuid() != 65534 ||
        getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
        getrlimit(RLIMIT_FSIZE, &limit) || limit.rlim_cur != 16384 || limit.rlim_max != 16384 ||
        getrlimit(RLIMIT_NPROC, &limit) || limit.rlim_cur != 2 || limit.rlim_max != 2)
        return 1;
    if (lstat("/", &root) || !S_ISDIR(root.st_mode) || root.st_uid || root.st_gid ||
        (root.st_mode & 07777) != 0755 || access("/", W_OK) != -1 || errno != EACCES)
        return 2;
    if (lstat("/tmp", &tmp) || !S_ISDIR(tmp.st_mode) || tmp.st_dev == root.st_dev ||
        tmp.st_uid != 65534 || tmp.st_gid != 65534 || (tmp.st_mode & 07777) != 0700)
        return 3;

    int count = 1, orphan = 0;
    if (argc == 2 && !strcmp(argv[1], "none"))
        return 0;
    if (argc == 2 && !strcmp(argv[1], "repeat"))
        count = 2;
    else if (argc == 2 && !strcmp(argv[1], "linger"))
        orphan = 1;
    else if (argc != 1)
        return 4;

    for (int i = 0; i < count; i++) {
        pid_t child = fork();
        if (child < 0)
            return 5;
        if (!child)
            _exit(orphan ? linger() : child_work());
        if (orphan)
            _exit(0);
        int status;
        pid_t reaped;
        do {
            reaped = waitpid(child, &status, 0);
        } while (reaped < 0 && errno == EINTR);
        if (reaped != child || !WIFEXITED(status) || WEXITSTATUS(status) != 7)
            return 6;
    }
    return write(STDOUT_FILENO, message, sizeof message - 1) == sizeof message - 1 ? 0 : 12;
}
