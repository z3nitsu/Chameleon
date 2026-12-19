// SPDX-License-Identifier: GPL-3.0-or-later
// Included only by the disposable guest's init, after nanoseconds().
#include <netinet/in.h>
#include <strings.h>

static int dns_fd = -1, http_fd = -1;

static void services_close(void)
{
    if (dns_fd >= 0)
        close(dns_fd);
    if (http_fd >= 0)
        close(http_fd);
    dns_fd = http_fd = -1;
}

static int services_bind(void)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(53)
    };
    dns_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (dns_fd < 0 || bind(dns_fd, (struct sockaddr *)&addr, sizeof addr))
        goto failed;
    addr.sin_port = htons(80);
    http_fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (http_fd >= 0 && !bind(http_fd, (struct sockaddr *)&addr, sizeof addr) &&
        !listen(http_fd, 4))
        return 0;
failed:
    {
        int err = errno;
        services_close();
        errno = err;
        return -1;
    }
}

static int service_alnum(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9');
}

static int service_hostname(const char *name)
{
    if (strlen(name) > 63)
        return 0;
    int first = 1;
    for (; *name; name++) {
        if (*name == '.') {
            if (first || name[-1] == '-')
                return 0;
            first = 1;
        } else {
            if (!service_alnum(*name) && (first || *name != '-'))
                return 0;
            first = 0;
        }
    }
    return !first && name[-1] != '-';
}

struct service_log {
    int fd, count;
};

static void service_write(int fd, const char *line, size_t len)
{
    ssize_t n;
    do {
        n = write(fd, line, len);
    } while (n < 0 && errno == EINTR);
    if (n != (ssize_t)len)
        _exit(1);
}

static void service_partial(struct service_log *log)
{
    if (log->count >= 0) {
        service_write(log->fd, "PARTIAL\n", 8);
        log->count = -1;
    }
}

static void service_record(struct service_log *log, const char *host,
                           const char *path, int status)
{
    if (log->count < 0)
        return;
    int64_t now = nanoseconds();
    if (now < 0 || log->count == 8) {
        service_partial(log);
        return;
    }
    char line[192];
    int n = path ? snprintf(line, sizeof line, "HTTP %" PRId64 " %s %s %d\n",
                            now, host, path, status)
                 : snprintf(line, sizeof line, "DNS %" PRId64 " %s %d\n",
                            now, host, status);
    if (n <= 0 || (size_t)n >= sizeof line) {
        service_partial(log);
        return;
    }
    service_write(log->fd, line, (size_t)n);
    log->count++;
}

static int service_dns(struct service_log *log, int broken)
{
    static const unsigned char answer[] = {
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 127, 0, 0, 1
    };
    unsigned char msg[512 + sizeof answer];
    struct sockaddr_in peer;
    socklen_t len = sizeof peer;
    ssize_t size = recvfrom(dns_fd, msg, 512, MSG_TRUNC, (struct sockaddr *)&peer, &len);
    if (size < 12 || size > 512 || len != sizeof peer ||
        peer.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        (msg[2] & ~1) || msg[3] || memcmp(msg + 4, "\0\1\0\0\0\0\0\0", 8))
        return 0;

    char name[64];
    size_t pos = 12, n = 0, end = (size_t)size;
    while (pos < end && msg[pos]) {
        size_t label = msg[pos++];
        if (label > 63 || pos + label > end || n + !!n + label > 63)
            return 0;
        if (n)
            name[n++] = '.';
        while (label--) {
            unsigned char c = msg[pos++];
            if (!service_alnum(c) && c != '-')
                return 0;
            name[n++] = (char)c;
        }
    }
    name[n] = 0;
    if (pos + 5 != end || memcmp(msg + pos, "\0\0\1\0\1", 5) || !service_hostname(name))
        return 0;
    msg[2] |= 0x84; // Authoritative response, preserve recursion desired.
    msg[3] = broken ? 3 : 0;
    if (!broken) {
        msg[7] = 1;
        memcpy(msg + end, answer, sizeof answer);
        end += sizeof answer;
    }
    if (sendto(dns_fd, msg, end, 0, (struct sockaddr *)&peer, len) != (ssize_t)end)
        return 0;
    service_record(log, name, NULL, msg[3]);
    return 1;
}

static int service_http(struct service_log *log, int fd, char *request, int broken)
{
    char *line = strstr(request, "\r\n");
    if (!line || strncmp(request, "GET /", 5))
        return 0;
    *line = 0;
    char *path = request + 4, *version = strchr(path, ' ');
    if (!version || version - path > 64 ||
        (strcmp(version, " HTTP/1.0") && strcmp(version, " HTTP/1.1")))
        return 0;
    *version = 0;
    for (char *p = path; *p; p++)
        if (!service_alnum(*p) && !strchr("._/-", *p))
            return 0;

    char *host = NULL;
    line += 2;
    while (strcmp(line, "\r\n")) {
        char *next = strstr(line, "\r\n");
        if (!next)
            return 0;
        *next = 0;
        char *colon = strchr(line, ':');
        if (!colon || colon == line)
            return 0;
        *colon = 0;
        for (char *p = line; *p; p++)
            if (!service_alnum(*p) && *p != '-')
                return 0;
        char *value = colon + 1;
        for (char *p = value; *p; p++)
            if ((*p < ' ' && *p != '\t') || *p > '~')
                return 0;
        value += strspn(value, " \t");
        char *tail = next;
        while (tail > value && (tail[-1] == ' ' || tail[-1] == '\t'))
            *--tail = 0;
        if (!strcasecmp(line, "Host")) {
            if (host)
                return 0;
            host = value;
            char *port = strchr(host, ':');
            if (port && !strcmp(port, ":80"))
                *port = 0;
            if (!service_hostname(host))
                return 0;
        } else if (!strcasecmp(line, "Transfer-Encoding") ||
                   !strcasecmp(line, "Content-Length")) {
            return 0;
        }
        line = next + 2;
    }
    if (!host)
        return 0;
    const char *reply = broken ?
        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" :
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    size_t len = strlen(reply);
    if (send(fd, reply, len, MSG_NOSIGNAL) != (ssize_t)len)
        return 0;
    service_record(log, host, path, broken ? 503 : 200);
    return 1;
}

// One TCP client at a time. Keep servicing UDP while awaiting fragmented headers.
static void services_loop(int output, int shutdown_fd, int broken)
{
    struct service_log log = {.fd = output};
    struct pollfd sockets[] = {
        {dns_fd, POLLIN, 0}, {http_fd, POLLIN, 0}, {-1, POLLIN, 0}, {shutdown_fd, POLLIN, 0}
    };
    char request[2049];
    size_t length = 0;
    int64_t deadline = 0;
    for (;;) {
        int client = sockets[2].fd;
        sockets[1].fd = client < 0 ? http_fd : -1;
        if (poll(sockets, 4, client < 0 ? -1 : 25) < 0) {
            if (errno == EINTR)
                continue;
            service_partial(&log);
            _exit(1);
        }
        // PID 1 closes the stop pipe after reaping the application. Finish
        // the preceding send and its record together before acknowledging.
        if (sockets[3].revents) {
            if (sockets[3].revents != POLLHUP)
                _exit(1);
            if (client >= 0 || poll(sockets, 2, 0) != 0)
                service_partial(&log);
            return;
        }
        if (sockets[0].revents && !service_dns(&log, broken))
            service_partial(&log);
        int64_t now = nanoseconds();
        if (now < 0) {
            service_partial(&log);
            _exit(1);
        }
        if (client < 0) {
            if (sockets[1].revents) {
                sockets[2].fd = accept4(http_fd, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (sockets[2].fd < 0)
                    service_partial(&log);
                deadline = now + 250000000;
                length = 0;
            }
            continue;
        }
        int ok = 0;
        if (now < deadline) {
            if (!sockets[2].revents)
                continue;
            ssize_t n = recv(client, request + length, sizeof request - 1 - length, 0);
            if (n > 0 && !memchr(request + length, 0, (size_t)n)) {
                length += (size_t)n;
                request[length] = 0;
                char *end = strstr(request, "\r\n\r\n");
                if (!end && length < sizeof request - 1)
                    continue;
                if (end && end + 4 == request + length)
                    ok = service_http(&log, client, request, broken);
            }
        }
        if (close(client) || !ok)
            service_partial(&log);
        sockets[2].fd = -1;
    }
}
