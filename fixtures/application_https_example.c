// SPDX-License-Identifier: GPL-3.0-or-later
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

enum { INVALID = -2, DNS_TIMEOUT = -1, TLS_FAILURE = -3 };

static int probe(int type, int port, int (*exchange)(int))
{
    const struct sockaddr_in peer = {
        .sin_family = AF_INET, .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK)
    };
    const struct timeval timeout = { .tv_usec = 750000 };
    int fd = socket(AF_INET, type, 0);
    if (fd < 0)
        return INVALID;
    int result = INVALID;
    if (!setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout) &&
        !setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout)) {
        if (!connect(fd, (const struct sockaddr *)&peer, sizeof peer))
            result = exchange(fd);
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
        0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 127, 0, 0, 1
    };
    unsigned char reply[sizeof query + sizeof answer + 1];
    if (send(fd, query, sizeof query, MSG_NOSIGNAL) != sizeof query)
        return INVALID;
    ssize_t n = recv(fd, reply, sizeof reply, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
        return DNS_TIMEOUT;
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

static int exchange_http(int fd, SSL *tls)
{
    static const char request[] =
        "GET /fixture HTTP/1.1\r\nHost: fixture.test\r\nConnection: close\r\n\r\n";
    static const char ok[] =
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
        "Content-Length: 18\r\nConnection: close\r\n\r\nChameleon fixture\n";
    static const char unavailable[] =
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\n"
        "Content-Length: 18\r\nConnection: close\r\n\r\nChameleon fixture\n";
    const int length = sizeof request - 1;
    if (tls) {
        if (SSL_write(tls, request, length) != length)
            return INVALID;
    } else if (send(fd, request, length, MSG_NOSIGNAL) != length) {
        return INVALID;
    }

    // Require EOF (authenticated close_notify over TLS) and reject extra data.
    char reply[sizeof unavailable];
    size_t used = 0;
    while (used < sizeof reply) {
        int space = sizeof reply - used;
        if (tls) {
            int n = SSL_read(tls, reply + used, space);
            if (n <= 0) {
                if (SSL_get_error(tls, n) != SSL_ERROR_ZERO_RETURN)
                    return INVALID;
                break;
            }
            used += n;
        } else {
            ssize_t n = recv(fd, reply + used, space, 0);
            if (n < 0)
                return INVALID;
            if (!n)
                break;
            used += n;
        }
    }
    if (used == sizeof ok - 1 && !memcmp(reply, ok, used))
        return 200;
    if (used == sizeof unavailable - 1 && !memcmp(reply, unavailable, used))
        return 503;
    return INVALID;
}

static int http(int fd)
{
    return exchange_http(fd, NULL);
}

static int https(int fd)
{
    int result = TLS_FAILURE;
    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    SSL *tls = NULL;
    BIO *file = BIO_new_file("/etc/chameleon.pem", "r");
    X509 *pin = file ? PEM_read_bio_X509(file, NULL, NULL, NULL) : NULL;
    BIO_free(file);
    if (!ctx || !pin || !SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) ||
        !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) ||
        !X509_STORE_add_cert(SSL_CTX_get_cert_store(ctx), pin))
        goto done;

    SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    tls = SSL_new(ctx);
    if (!tls || !SSL_set_fd(tls, fd) ||
        !SSL_set_tlsext_host_name(tls, "fixture.test") ||
        !SSL_set1_host(tls, "fixture.test") || SSL_connect(tls) != 1 ||
        SSL_get_verify_result(tls) != X509_V_OK)
        goto done;

    // Even a different leaf signed by the trusted certificate is out of scope.
    X509 *peer = SSL_get_peer_certificate(tls);
    if (peer && X509_cmp(peer, pin) == 0)
        result = exchange_http(fd, tls);
    X509_free(peer);
done:
    SSL_free(tls);
    SSL_CTX_free(ctx);
    X509_free(pin);
    return result;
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
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR)
        return 1;
    int rcode = probe(SOCK_DGRAM, 53, dns);
    if (rcode == DNS_TIMEOUT)
        return report("/tmp/dns-timeout.tmp", "dns-timeout\n");
    if (rcode == INVALID)
        return 4;
    // Probe literal loopback even after NXDOMAIN.
    int plain = probe(SOCK_STREAM, 80, http);
    if (plain == INVALID)
        return 5;
    int secure = probe(SOCK_STREAM, 443, https);
    if (secure == TLS_FAILURE)
        return 6;
    if (secure == INVALID)
        return 7;
    if (rcode == 0 && plain == 200 && secure == 200)
        return report("/tmp/secure.tmp", "secure\n");
    if (rcode == 3 && plain == 503 && secure == 503)
        return report("/tmp/unavailable.tmp", "unavailable\n");
    return 8;
}
