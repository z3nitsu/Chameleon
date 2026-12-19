// SPDX-License-Identifier: GPL-3.0-or-later
// Included only by application_init.c. Guest diagnostics supplement host admission.
#include <linux/pkt_sched.h>

enum { PACKET_PRNG_SEED = 14, PACKET_HANDLE = 0x10000, PACKET_LIMIT = 128 };
static struct tc_netem_qopt packet_options;
static uint64_t packet_delay_ns, packet_seed;
static int packet_active;

static int packet_load_module(void)
{
    int fd = open("/sch_netem.ko", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return 0;
    struct stat st;
    int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && (st.st_mode & 07777) == 0400 &&
             !st.st_uid && !st.st_gid && st.st_nlink == 1 &&
             st.st_size > 0 && st.st_size <= 1024 * 1024 &&
             syscall(SYS_finit_module, fd, "", 0) == 0;
    return close(fd) == 0 && ok;
}

// A 64-bit netem value is only aligned to four bytes on the wire.
struct packet_value {
    struct rtattr attr;
    unsigned char data[8];
};

struct packet_request {
    struct nlmsghdr header;
    struct tcmsg tc;
    struct rtattr kind;
    char name[8];
    struct rtattr options;
    struct tc_netem_qopt config;
    struct packet_value delay, seed;
};

static int packet_check_options(struct rtattr *options)
{
    int len = RTA_PAYLOAD(options);
    if (len < (int)sizeof packet_options ||
        memcmp(RTA_DATA(options), &packet_options, sizeof packet_options))
        return 0;
    len -= sizeof packet_options;
    struct rtattr *attr = (struct rtattr *)((unsigned char *)RTA_DATA(options) +
                                            sizeof packet_options);
    // Linux emits inactive controls too. Reject extra impairment models.
    static const unsigned char zeros[16];
    const struct {
        unsigned type, size;
        const void *value;
    } expected[] = {
        {TCA_NETEM_LATENCY64, 8, &packet_delay_ns},
        {TCA_NETEM_JITTER64, 8, zeros},
        {TCA_NETEM_CORR, sizeof(struct tc_netem_corr), zeros},
        {TCA_NETEM_REORDER, sizeof(struct tc_netem_reorder), zeros},
        {TCA_NETEM_CORRUPT, sizeof(struct tc_netem_corrupt), zeros},
        {TCA_NETEM_RATE, sizeof(struct tc_netem_rate), zeros},
        {PACKET_PRNG_SEED, 8, &packet_seed}
    };
    for (size_t i = 0; i < sizeof expected / sizeof expected[0]; i++) {
        if (expected[i].type == PACKET_PRNG_SEED && RTA_OK(attr, len) &&
            attr->rta_type == TCA_NETEM_PAD && !RTA_PAYLOAD(attr))
            attr = RTA_NEXT(attr, len);
        if (!RTA_OK(attr, len) || attr->rta_type != expected[i].type ||
            RTA_PAYLOAD(attr) != expected[i].size ||
            memcmp(RTA_DATA(attr), expected[i].value, expected[i].size))
            return 0;
        attr = RTA_NEXT(attr, len);
    }
    return len == 0;
}

static int packet_readback(struct nlmsghdr *header, struct tc_stats *stats)
{
    if (header->nlmsg_type != RTM_NEWQDISC ||
        header->nlmsg_len < NLMSG_LENGTH(sizeof(struct tcmsg)))
        return 0;
    struct tcmsg *tc = NLMSG_DATA(header);
    if (tc->tcm_family != AF_UNSPEC || tc->tcm_ifindex != 1 ||
        tc->tcm_parent != TC_H_ROOT || tc->tcm_handle != PACKET_HANDLE)
        return 0;
    int len = TCA_PAYLOAD(header);
    unsigned seen = 0;
    for (struct rtattr *attr = TCA_RTA(tc); RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
        unsigned type = attr->rta_type;
        if (type == TCA_PAD && !RTA_PAYLOAD(attr))
            continue;
        if (type >= 32 || (seen & (1U << type)))
            return 0;
        seen |= 1U << type;
        switch (type) {
        case TCA_KIND:
            if (RTA_PAYLOAD(attr) != sizeof "netem" ||
                memcmp(RTA_DATA(attr), "netem", sizeof "netem"))
                return 0;
            break;
        case TCA_OPTIONS:
            if (!packet_check_options(attr))
                return 0;
            break;
        case TCA_STATS:
            if (RTA_PAYLOAD(attr) != sizeof *stats)
                return 0;
            memcpy(stats, RTA_DATA(attr), sizeof *stats);
            break;
        case TCA_HW_OFFLOAD:
            if (RTA_PAYLOAD(attr) != 1 || *(unsigned char *)RTA_DATA(attr))
                return 0;
            break;
        case TCA_STATS2:
        case TCA_XSTATS:
            break;
        default:
            return 0;
        }
    }
    unsigned required = (1U << TCA_KIND) | (1U << TCA_OPTIONS) |
                        (1U << TCA_STATS) | (1U << TCA_HW_OFFLOAD);
    return !len && (seen & required) == required && stats->qlen <= PACKET_LIMIT;
}

// One unsubscribed socket per transaction. GET addresses the exact root handle.
static int packet_exchange(struct tc_stats *stats)
{
    struct packet_request request = {
        .header = {.nlmsg_len = NLMSG_LENGTH(sizeof(struct tcmsg)),
                   .nlmsg_type = RTM_GETQDISC, .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1},
        .tc = {.tcm_ifindex = 1, .tcm_handle = PACKET_HANDLE, .tcm_parent = TC_H_ROOT}
    };
    if (stats) {
        // RTM_GETQDISC returns a single notification for this handle when echoed.
        request.header.nlmsg_flags |= NLM_F_ECHO;
    } else {
        request.header.nlmsg_len = sizeof request;
        request.header.nlmsg_type = RTM_NEWQDISC;
        request.header.nlmsg_flags |= NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK;
        request.kind = (struct rtattr){RTA_LENGTH(sizeof "netem"), TCA_KIND};
        memcpy(request.name, "netem", sizeof "netem");
        request.options = (struct rtattr){
            RTA_LENGTH(sizeof request.config + 2 * sizeof(struct packet_value)), TCA_OPTIONS
        };
        request.config = packet_options;
        request.delay.attr = (struct rtattr){RTA_LENGTH(8), TCA_NETEM_LATENCY64};
        request.seed.attr = (struct rtattr){RTA_LENGTH(8), PACKET_PRNG_SEED};
        memcpy(request.delay.data, &packet_delay_ns, 8);
        memcpy(request.seed.data, &packet_seed, 8);
    }
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_ROUTE);
    if (fd < 0)
        return 0;
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    struct pollfd stream = {fd, POLLIN, 0};
    size_t size = request.header.nlmsg_len;
    union {
        struct nlmsghdr header;
        unsigned char bytes[4096];
    } reply;
    int ok = sendto(fd, &request, size, 0, (struct sockaddr *)&kernel, sizeof kernel) ==
             (ssize_t)size && poll(&stream, 1, 500) == 1 && stream.revents == POLLIN;
    if (ok) {
        socklen_t length = sizeof kernel;
        ssize_t n = recvfrom(fd, reply.bytes, sizeof reply.bytes, MSG_TRUNC,
                             (struct sockaddr *)&kernel, &length);
        ok = n >= (ssize_t)sizeof reply.header && n <= (ssize_t)sizeof reply.bytes &&
             length == sizeof kernel && kernel.nl_family == AF_NETLINK &&
             !kernel.nl_pid && (!kernel.nl_groups || (stats && kernel.nl_groups == RTMGRP_TC)) &&
             reply.header.nlmsg_len == n &&
             reply.header.nlmsg_seq == 1 && !(reply.header.nlmsg_flags &
                                               (NLM_F_MULTI | NLM_F_DUMP_INTR));
        if (ok && stats)
            ok = packet_readback(&reply.header, stats);
        else if (ok) {
            struct nlmsgerr *ack = NLMSG_DATA(&reply.header);
            ok = reply.header.nlmsg_type == NLMSG_ERROR &&
                 reply.header.nlmsg_len == NLMSG_LENGTH(sizeof *ack) && !ack->error &&
                 !memcmp(&ack->msg, &request.header, sizeof request.header);
        }
    }
    return close(fd) == 0 && ok;
}

static int packet_setup(unsigned delay_ms, unsigned loss_percent, uint32_t seed, int modular)
{
    if (packet_active || getpid() != 1 || getuid() || delay_ms > 250 || loss_percent > 100 ||
        !seed || (modular != 0 && modular != 1) || if_nametoindex("lo") != 1 ||
        (modular && !packet_load_module()))
        return 0;
    packet_delay_ns = (uint64_t)delay_ms * 1000000;
    packet_seed = seed;
    packet_options = (struct tc_netem_qopt){
        .limit = PACKET_LIMIT, .latency = packet_delay_ns >> 6, // Linux PSCHED_NS2TICKS
        .loss = ((uint64_t)loss_percent * UINT32_MAX + 50) / 100
    };
    struct tc_stats stats = {0};
    packet_active = packet_exchange(NULL) && packet_exchange(&stats) &&
                    !stats.bytes && !stats.packets && !stats.drops && !stats.overlimits &&
                    !stats.bps && !stats.pps && !stats.qlen && !stats.backlog;
    return packet_active;
}

static int packet_finish(unsigned *packets, unsigned *drops, unsigned *queued)
{
    struct tc_stats stats = {0};
    if (!packet_active || !packet_exchange(&stats))
        return 0;
    *packets = stats.packets;
    *drops = stats.drops;
    *queued = stats.qlen;
    packet_active = 0;
    return 1;
}
