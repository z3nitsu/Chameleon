// SPDX-License-Identifier: GPL-3.0-or-later
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static int exercise(int fd)
{
    unsigned char data[16384], copy[sizeof data];
    struct stat st;
    for (size_t i = 0; i < sizeof data; i++)
        data[i] = (unsigned char)('A' + i % 26);
    if (write(fd, data, sizeof data) != sizeof data ||
        pread(fd, copy, sizeof copy, 0) != sizeof copy || memcmp(data, copy, sizeof data))
        return 5;
    // pread leaves the write offset at the file size limit.
    if (write(fd, data, 1) != -1 || errno != EFBIG ||
        fstat(fd, &st) || st.st_size != sizeof data)
        return 6;
    return 0;
}

int main(void)
{
    static const char path[] = "/tmp/scratch.bin";
    static const char message[] = "bounded-scratch-ok\n";
    struct rlimit limit;
    struct stat root, tmp;
    if (getuid() != 65534 || geteuid() != 65534 ||
        getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1 ||
        getrlimit(RLIMIT_FSIZE, &limit) || limit.rlim_cur != 16384 || limit.rlim_max != 16384)
        return 1;
    if (lstat("/", &root) || !S_ISDIR(root.st_mode) || root.st_uid || root.st_gid ||
        (root.st_mode & 07777) != 0755 || access("/", W_OK) != -1 || errno != EACCES)
        return 2;
    if (lstat("/tmp", &tmp) || !S_ISDIR(tmp.st_mode) || tmp.st_dev == root.st_dev ||
        tmp.st_uid != 65534 || tmp.st_gid != 65534 || (tmp.st_mode & 07777) != 0700 ||
        signal(SIGXFSZ, SIG_IGN) == SIG_ERR)
        return 3;
    int fd = open(path, O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR, 0600);
    if (fd < 0)
        return 4;
    int result = exercise(fd);
    int closed = close(fd);
    if (unlink(path) || closed)
        return 7;
    if (result)
        return result;
    return write(STDOUT_FILENO, message, sizeof message - 1) == sizeof message - 1 ? 0 : 8;
}
