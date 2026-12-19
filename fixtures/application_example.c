// SPDX-License-Identifier: GPL-3.0-or-later
#include <sys/prctl.h>
#include <unistd.h>

int main(void)
{
    static const char message[] = "guest-only-ok\n";
    if (getuid() != 65534 || geteuid() != 65534 ||
        getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 1;
    return write(STDOUT_FILENO, message, sizeof message - 1) == sizeof message - 1 ? 0 : 2;
}
