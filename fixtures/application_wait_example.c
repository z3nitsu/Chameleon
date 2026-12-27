// SPDX-License-Identifier: GPL-3.0-or-later
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <string.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    static const char message[] = "wait-ok\n";
    if (getuid() != 65534 || geteuid() != 65534 ||
        getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 1;
    if (argc != 1 && (argc != 2 || strcmp(argv[1], "overrun")))
        return 2;
    struct timespec deadline;
    if (clock_gettime(CLOCK_MONOTONIC, &deadline))
        return 3;
    deadline.tv_sec += argc == 2 ? 12 : 4;
    int error;
    do {
        error = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
    } while (error == EINTR);
    if (error)
        return 4;
    return write(STDOUT_FILENO, message, sizeof message - 1) == sizeof message - 1 ? 0 : 5;
}
