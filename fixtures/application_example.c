// SPDX-License-Identifier: GPL-3.0-or-later
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(void)
{
    static const char message[] = "guest-only-ok\n";
    if (getuid() != 65534 || geteuid() != 65534 ||
        getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 1;
    static const char path[] = "/tmp/example.tmp";
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    // Truncating the empty file exercises IN_MODIFY under RLIMIT_FSIZE=0.
    if (fd < 0 || ftruncate(fd, 0) || close(fd) || unlink(path))
        return 3;
    return write(STDOUT_FILENO, message, sizeof message - 1) == sizeof message - 1 ? 0 : 2;
}
