// SPDX-License-Identifier: GPL-3.0-or-later
// Included by application_init.c after application_services.h. One private
// serial stream per VM, with exactly one outstanding request at a time.
static int shared_serial = -1, shared_https = -1;

static void shared_close(void)
{
    services_close();
    if (shared_serial >= 0)
        close(shared_serial);
    if (shared_https >= 0)
        close(shared_https);
    shared_serial = shared_https = -1;
}

static int shared_bind(void)
{
    struct sockaddr_in addr = {
        .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = htons(443)
    };
    struct stat st;
    struct termios term;
    if (services_bind())
        return -1;
    shared_https = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (shared_https < 0 || bind(shared_https, (struct sockaddr *)&addr, sizeof addr) ||
        listen(shared_https, 4))
        goto failed;
    shared_serial = open("/dev/ttyS1", O_RDWR | O_NONBLOCK | O_NOCTTY | O_CLOEXEC | O_NOFOLLOW);
    if (shared_serial < 0 || fstat(shared_serial, &st))
        goto failed;
    if (!S_ISCHR(st.st_mode) || st.st_rdev != makedev(4, 65) ||
        st.st_uid || st.st_gid || (st.st_mode & 07777) != 0600) {
        errno = EPERM;
        goto failed;
    }
    if (tcgetattr(shared_serial, &term))
        goto failed;
    cfmakeraw(&term);
    term.c_cflag &= ~(CRTSCTS | CSTOPB);
    term.c_cflag |= CLOCAL | CREAD;
    if (!cfsetispeed(&term, B115200) && !cfsetospeed(&term, B115200) &&
        !tcsetattr(shared_serial, TCSANOW, &term))
        return 0;
failed:
    {
        int err = errno;
        shared_close();
        errno = err;
        return -1;
    }
}

enum shared_status { SH_ERROR = -1, SH_OK, SH_STOP, SH_DISCONNECT };

// One absolute deadline across all short reads/writes of an exchange.
// A serial timeout or EOF poisons the stream. Never retry a partial RPC.
static int shared_io(int stop, int fd, short event, unsigned char *p, size_t len,
                     int64_t deadline, size_t *received)
{
    struct pollfd fds[] = {{stop, POLLIN, 0}, {fd, event, 0}};
    int failure = fd == shared_serial ? SH_ERROR : SH_DISCONNECT;
    while (len) {
        int64_t now = nanoseconds();
        if (now < 0)
            return SH_ERROR;
        if (now >= deadline)
            return failure;
        int ready = poll(fds, 2, (int)((deadline - now + 999999) / 1000000));
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0)
            return SH_ERROR;
        if (fds[0].revents)
            return fds[0].revents == POLLHUP ? SH_STOP : SH_ERROR;
        if (!(fds[1].revents & event))
            return failure;
        ssize_t n;
        if (event == POLLIN)
            n = read(fd, p, len);
        else if (fd == shared_serial)
            n = write(fd, p, len);
        else
            n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0 && (errno == EAGAIN || errno == EINTR))
            continue;
        if (n <= 0)
            return failure;
        if (received) {
            *received = (size_t)n;
            return SH_OK;
        }
        p += n;
        len -= (size_t)n;
    }
    return SH_OK;
}

struct shared_reply {
    unsigned char op, bytes[8192];
    size_t len;
};

static int shared_rpc(int stop, unsigned char op, unsigned char *data, size_t len,
                      struct shared_reply *reply)
{
    unsigned char header[] = {op, (unsigned char)(len >> 8), (unsigned char)len};
    int64_t now = nanoseconds();
    if (now < 0)
        return SH_ERROR;
    // Room for 10 KiB at 115200 baud plus up to 250 ms simulated latency.
    int64_t end = now + 1500000000;
    int rc = shared_io(stop, shared_serial, POLLOUT, header, sizeof header, end, NULL);
    if (rc == SH_OK)
        rc = shared_io(stop, shared_serial, POLLOUT, data, len, end, NULL);
    if (rc == SH_OK)
        rc = shared_io(stop, shared_serial, POLLIN, header, sizeof header, end, NULL);
    if (rc != SH_OK)
        return rc;
    reply->op = header[0];
    reply->len = ((size_t)header[1] << 8) | header[2];
    if (op == 'R')
        return reply->op == 'R' && !reply->len ? SH_OK : SH_ERROR;
    if (reply->op == 'X')
        return reply->len ? SH_ERROR : SH_OK;
    if (reply->len > sizeof reply->bytes || (!reply->len && reply->op != 'T') ||
        (reply->op != op && !(op == 'T' && reply->op == 'F')))
        return SH_ERROR;
    return shared_io(stop, shared_serial, POLLIN, reply->bytes, reply->len, end, NULL);
}

static int shared_dns(int stop)
{
    unsigned char query[512];
    struct shared_reply reply;
    struct sockaddr_in peer;
    socklen_t size = sizeof peer;
    ssize_t n = recvfrom(dns_fd, query, sizeof query, MSG_TRUNC, (struct sockaddr *)&peer, &size);
    if (n <= 0 || (size_t)n > sizeof query || size != sizeof peer ||
        peer.sin_family != AF_INET || ntohl(peer.sin_addr.s_addr) != INADDR_LOOPBACK)
        return SH_ERROR;
    int rc = shared_rpc(stop, 'D', query, (size_t)n, &reply);
    if (rc != SH_OK || reply.op == 'X')
        return rc;
    return sendto(dns_fd, reply.bytes, reply.len, MSG_NOSIGNAL,
                  (struct sockaddr *)&peer, size) == (ssize_t)reply.len ? SH_OK : SH_ERROR;
}

static int shared_tcp(int stop, int client, unsigned char op)
{
    unsigned char input[2048];
    struct shared_reply reply;
    size_t used_bytes = 0;
    int pending = 0;
    int64_t now = nanoseconds();
    if (now < 0)
        return SH_ERROR;
    int64_t end = now + (op == 'H' ? 500000000LL : 2750000000LL);
    for (;;) {
        size_t got = 0;
        int rc = shared_io(stop, client, POLLIN, input + used_bytes,
                           (op == 'H' ? 1024 : sizeof input) - used_bytes, end, &got);
        if (rc == SH_DISCONNECT)
            break;
        if (rc != SH_OK)
            return rc;
        used_bytes += got;
        if (op == 'H') {
            unsigned char *marker = memmem(input, used_bytes, "\r\n\r\n", 4);
            if (!marker && used_bytes < 1024)
                continue;
            if (!marker || marker + 4 != input + used_bytes)
                return SH_ERROR;
        }
        rc = shared_rpc(stop, op, input, used_bytes, &reply);
        if (rc != SH_OK || reply.op == 'X')
            return rc;
        used_bytes = 0;
        pending = reply.op == 'T';
        if (op == 'H')
            end += 1500000000;
        rc = shared_io(stop, client, POLLOUT, reply.bytes, reply.len, end, NULL);
        if (rc == SH_DISCONNECT)
            break;
        if (rc != SH_OK || !pending)
            return rc;
    }
    // Never let a new connection inherit a previous TLS conversation.
    return pending ? shared_rpc(stop, 'R', NULL, 0, &reply) : SH_OK;
}

static int shared_loop(int shutdown_fd)
{
    struct pollfd fds[] = {
        {shutdown_fd, POLLIN, 0}, {shared_serial, POLLIN, 0},
        {dns_fd, POLLIN, 0}, {http_fd, POLLIN, 0}, {shared_https, POLLIN, 0}
    };
    for (;;) {
        int ready = poll(fds, 5, -1);
        if (ready < 0 && errno == EINTR)
            continue;
        if (ready < 0)
            return -1;
        if (fds[0].revents)
            return fds[0].revents == POLLHUP ? 0 : -1;
        if (fds[1].revents) // No unsolicited frames.
            return -1;
        int rc;
        if (fds[2].revents) {
            rc = shared_dns(shutdown_fd);
        } else {
            int http = fds[3].revents != 0;
            int client = accept4(http ? http_fd : shared_https, NULL, NULL,
                                 SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (client < 0)
                return -1;
            rc = shared_tcp(shutdown_fd, client, http ? 'H' : 'T');
            if (close(client))
                return -1;
        }
        if (rc != SH_OK)
            return rc == SH_STOP ? 0 : -1;
    }
}
