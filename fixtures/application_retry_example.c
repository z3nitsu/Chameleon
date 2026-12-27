// SPDX-License-Identifier: GPL-3.0-or-later
#define _POSIX_C_SOURCE 200809L
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int http(int fd)
{
    static const char request[] =
        "GET /fixture HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n";
    static const char ok[] =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: 18\r\nConnection: close\r\n\r\nChameleon fixture\n";
    static const char unavailable[] =
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\n"
        "Content-Length: 18\r\nConnection: close\r\n\r\nChameleon fixture\n";
    if (send(fd, request, sizeof request - 1, MSG_NOSIGNAL) != sizeof request - 1)
        return -1;

    // Require clean EOF and reserve one extra byte to detect oversized replies.
    char reply[sizeof unavailable];
    ssize_t n = recv(fd, reply, sizeof reply, MSG_WAITALL);
    char extra;
    if (n <= 0 || recv(fd, &extra, 1, 0) != 0)
        return -1;
    if (n == sizeof ok - 1 && !memcmp(reply, ok, sizeof ok - 1))
        return 200;
    if (n == sizeof unavailable - 1 && !memcmp(reply, unavailable, sizeof unavailable - 1))
        return 503;
    return -1;
}

static int probe(void)
{
    const struct sockaddr_in peer = {
        .sin_family = AF_INET, .sin_port = htons(80),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    const struct timeval timeout = { .tv_usec = 750000 };
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int status = -1;
    if (!setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) &&
        !setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) &&
        !connect(fd, (const struct sockaddr *)&peer, sizeof peer))
        status = http(fd);
    return close(fd) ? -1 : status;
}

static int report(const char *path, const char *pattern)
{
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0)
        return 3;
    int failed = close(fd);
    failed |= unlink(path);
    if (failed)
        return 3;
    size_t len = strlen(pattern);
    return write(STDOUT_FILENO, pattern, len) == (ssize_t)len ? 0 : 2;
}

int main(void)
{
    if (getuid() != 65534 || geteuid() != 65534 ||
        getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 1;
    int status[3];
    for (int i = 0; i < 3; ++i)
        status[i] = probe();
    if (status[0] == 200 && status[1] == 503 && status[2] == 200)
        return report("/tmp/recovered", "200 503 200\n");
    if (status[0] == 200 && status[1] == 200 && status[2] == 200)
        return report("/tmp/healthy", "200 200 200\n");
    return 4;
}
