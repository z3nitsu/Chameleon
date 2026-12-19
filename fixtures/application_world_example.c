// SPDX-License-Identifier: GPL-3.0-or-later
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum { INVALID = -2, UNREACHABLE = -1 };

static int probe(int type, int port, int (*exchange)(int))
{
    const struct sockaddr_in peer = {
        .sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    const struct timeval timeout = { .tv_usec = 300000 };
    int fd = socket(AF_INET, type, 0);
    if (fd < 0)
        return INVALID;
    int result = INVALID;
    if (!setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) &&
        !setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout)) {
        if (!connect(fd, (const struct sockaddr *)&peer, sizeof peer))
            result = exchange(fd);
        else if (errno == ENETUNREACH || errno == EHOSTUNREACH)
            result = UNREACHABLE;
    }
    return close(fd) ? INVALID : result;
}

static int dns(int fd)
{
    static const unsigned char query[] = {
        0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        7, 'f', 'i', 'x', 't', 'u', 'r', 'e', 4, 't', 'e', 's', 't',
        0, 0, 1, 0, 1
    };
    static const unsigned char answer[] = {
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1
    };
    unsigned char reply[sizeof query + sizeof answer + 1];
    if (send(fd, query, sizeof query, MSG_NOSIGNAL) != sizeof query)
        return INVALID;
    ssize_t n = recv(fd, reply, sizeof reply, 0);
    unsigned char expected[sizeof query];
    memcpy(expected, query, sizeof query);
    expected[2] = 0x84;
    if (n == sizeof query) {
        expected[3] = 3;
        return memcmp(reply, expected, sizeof expected) ? INVALID : 3;
    }
    expected[7] = 1;
    if (n != sizeof query + sizeof answer || memcmp(reply, expected, sizeof expected) ||
        memcmp(reply + sizeof query, answer, sizeof answer))
        return INVALID;
    return 0;
}

static int http(int fd)
{
    static const char request[] =
        "GET / HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n";
    static const char ok[] =
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    static const char unavailable[] =
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    if (send(fd, request, sizeof request - 1, MSG_NOSIGNAL) != sizeof request - 1)
        return INVALID;
    // Read through EOF, with one extra byte to reject oversized replies.
    char reply[sizeof unavailable];
    ssize_t n = recv(fd, reply, sizeof reply, MSG_WAITALL);
    char extra;
    if (n <= 0 || recv(fd, &extra, 1, 0) != 0)
        return INVALID;
    if (n == sizeof ok - 1 && !memcmp(reply, ok, sizeof ok - 1))
        return 200;
    if (n == sizeof unavailable - 1 && !memcmp(reply, unavailable, sizeof unavailable - 1))
        return 503;
    return INVALID;
}

static int report(const char *path, const char *message)
{
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
    if (fd < 0)
        return 3;
    int failed = ftruncate(fd, 0);
    failed |= close(fd);
    failed |= unlink(path);
    if (failed)
        return 3;
    size_t len = strlen(message);
    return write(STDOUT_FILENO, message, len) == (ssize_t)len ? 0 : 2;
}

int main(void)
{
    if (getuid() != 65534 || geteuid() != 65534 ||
        getgid() != 65534 || getegid() != 65534 ||
        getgroups(0, NULL) != 0 || prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) != 1)
        return 1;
    int rcode = probe(SOCK_DGRAM, 53, dns);
    // Always probe the literal loopback address, including after NXDOMAIN.
    int status = probe(SOCK_STREAM, 80, http);
    if (rcode == 0 && status == 200)
        return report("/tmp/online.tmp", "online\n");
    if (rcode == 3 && status == 503)
        return report("/tmp/unavailable.tmp", "unavailable\n");
    if (rcode == UNREACHABLE && status == UNREACHABLE)
        return report("/tmp/offline.tmp", "offline\n");
    return 4;
}
