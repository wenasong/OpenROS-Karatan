/*
 * openros-torch-cap — High-speed static PCAP packet capture helper for `/tool/torch`.
 *
 * Replaces `tcpdump` + `libpcap` as the default Torch capture backend in
 * OpenROS-Karatan, producing standard little-endian PCAP v2.4 streams
 * 100% compatible with `crates/openros-daemons/src/torch.rs::read_pcap_stream`.
 *
 * Modes:
 *   openros-torch-cap <iface> [snaplen]
 *       Captures live wire frames from <iface> (or `any` using Linux cooked v1,
 *       LINKTYPE_LINUX_SLL=113) with snaplen clamped to 64..65535 (default 128),
 *       streaming immediate-mode PCAP records to stdout.
 *
 *   openros-torch-cap --self-test [count] [snaplen]
 *       Unprivileged mode (no CAP_NET_RAW needed): emits `count` (default 1000)
 *       synthetic valid PCAP Ethernet/IPv4/TCP frames to stdout for CI tests
 *       and throughput benchmarks.
 *
 * Exit codes:
 *   0  Clean exit / --help / --self-test success
 *   2  Invalid command-line arguments
 *   3  Interface not found
 *   4  Failed to open AF_PACKET socket
 *   5  Failed to bind AF_PACKET socket
 *   6  I/O failure writing PCAP header
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#if defined(__has_include)
#  if __has_include(<netpacket/packet.h>)
#    include <netpacket/packet.h>
#    define OPENROS_HAVE_NETPACKET_H 1
#  endif
#endif

#ifndef OPENROS_HAVE_NETPACKET_H
struct sockaddr_ll {
    unsigned short sll_family;
    unsigned short sll_protocol;
    int            sll_ifindex;
    unsigned short sll_hatype;
    unsigned char  sll_pkttype;
    unsigned char  sll_halen;
    unsigned char  sll_addr[8];
};

struct packet_mreq {
    int            mr_ifindex;
    unsigned short mr_type;
    unsigned short mr_alen;
    unsigned char  mr_address[8];
};
#endif

#ifndef AF_PACKET
#define AF_PACKET 17
#endif
#ifndef SOL_PACKET
#define SOL_PACKET 263
#endif
#ifndef PACKET_ADD_MEMBERSHIP
#define PACKET_ADD_MEMBERSHIP 1
#endif
#ifndef PACKET_MR_PROMISC
#define PACKET_MR_PROMISC 1
#endif
#ifndef ETH_P_ALL
#define ETH_P_ALL 0x0003u
#endif
#ifndef MSG_TRUNC
#define MSG_TRUNC 0x20
#endif
#ifndef SIOCGIFHWADDR
#define SIOCGIFHWADDR 0x8927
#endif

#define ARPHRD_ETHER_VAL    1u
#define ARPHRD_PPP_VAL      512u
#define ARPHRD_TUNNEL_VAL   768u
#define ARPHRD_LOOPBACK_VAL 772u
#define ARPHRD_NONE_VAL     65534u

#define PCAP_MAGIC_LE      0xA1B2C3D4u
#define PCAP_VER_MAJOR     2u
#define PCAP_VER_MINOR     4u
#define LINKTYPE_ETHERNET  1u
#define LINKTYPE_RAW       101u
#define LINKTYPE_LINUX_SLL 113u

#define SNAPLEN_DEFAULT 128u
#define SNAPLEN_MIN     64u
#define SNAPLEN_MAX     65535u

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void usage(void) {
    static const char msg[] =
        "Usage:\n"
        "  openros-torch-cap <iface|any> [snaplen]          Capture live PCAP stream (default snaplen 128)\n"
        "  openros-torch-cap --self-test [count] [snaplen]  Emit synthetic PCAP frames to stdout\n"
        "  openros-torch-cap --help                         Show this help\n";
    ssize_t ignored = write(2, msg, sizeof(msg) - 1);
    (void)ignored;
}

static inline void put_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static int parse_u64_strict(const char *s, uint64_t *out) {
    if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long val = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)val;
    return 0;
}

static uint32_t clamp_snaplen(uint64_t v) {
    if (v < SNAPLEN_MIN) {
        return SNAPLEN_MIN;
    }
    if (v > SNAPLEN_MAX) {
        return SNAPLEN_MAX;
    }
    return (uint32_t)v;
}

static int write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) {
                if (g_stop) {
                    return -1;
                }
                continue;
            }
            return -1;
        }
        if (w == 0) {
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static void encode_pcap_global_hdr(uint8_t hdr[24], uint32_t snaplen, uint32_t linktype) {
    put_le32(hdr + 0, PCAP_MAGIC_LE);
    put_le16(hdr + 4, PCAP_VER_MAJOR);
    put_le16(hdr + 6, PCAP_VER_MINOR);
    put_le32(hdr + 8, 0u);  /* thiszone */
    put_le32(hdr + 12, 0u); /* sigfigs */
    put_le32(hdr + 16, snaplen);
    put_le32(hdr + 20, linktype);
}

static inline void encode_pcap_rec_hdr(
    uint8_t hdr[16],
    uint32_t ts_sec,
    uint32_t ts_usec,
    uint32_t incl_len,
    uint32_t orig_len
) {
    put_le32(hdr + 0, ts_sec);
    put_le32(hdr + 4, ts_usec);
    put_le32(hdr + 8, incl_len);
    put_le32(hdr + 12, orig_len);
}

static int run_self_test(uint64_t count, uint32_t snaplen) {
    uint8_t ghdr[24];
    encode_pcap_global_hdr(ghdr, snaplen, LINKTYPE_ETHERNET);
    if (write_all(1, ghdr, sizeof(ghdr)) != 0) {
        return 6;
    }

    /*
     * Base 64-byte valid Ethernet II + IPv4 + TCP frame:
     *   Eth (14B) + IPv4 (20B, DSCP=46 EF, proto=6 TCP) + TCP (20B) + Payload (10B)
     */
    uint8_t frame[64] = {
        /* dst MAC: 02:00:00:00:00:02 */
        0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
        /* src MAC: 02:00:00:00:00:01 */
        0x02, 0x00, 0x00, 0x00, 0x00, 0x01,
        /* EtherType: IPv4 (0x0800) */
        0x08, 0x00,
        /* IPv4 header (20 bytes): ver=4 ihl=5, DSCP=46 (0xB8), tot_len=50 */
        0x45, 0xB8, 0x00, 0x32, 0x00, 0x01, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00,
        /* src IP: 192.168.88.10 */
        192, 168, 88, 10,
        /* dst IP: 10.0.0.1 */
        10, 0, 0, 1,
        /* TCP header (20 bytes): sport=49152, dport=443 */
        0xC0, 0x00, 0x01, 0xBB,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0x50, 0x10, 0xFF, 0xFF,
        0x00, 0x00, 0x00, 0x00,
        /* 10-byte payload */
        'O', 'p', 'e', 'n', 'R', 'O', 'S', 'T', 'C', 'P'
    };

    const uint32_t incl_len = (snaplen < sizeof(frame)) ? snaplen : (uint32_t)sizeof(frame);
    const size_t rec_size = 16u + (size_t)incl_len;

    /* 64 KiB output staging buffer for high-speed streaming in self-test mode. */
    uint8_t outbuf[65536];
    size_t out_used = 0;

    uint32_t base_sec = 1767139200u; /* 2025-12-31T00:00:00Z */
    for (uint64_t i = 0; i < count; i++) {
        if (out_used + rec_size > sizeof(outbuf)) {
            if (write_all(1, outbuf, out_used) != 0) {
                return 0;
            }
            out_used = 0;
        }

        uint8_t flow = (uint8_t)(i & 0x0Fu);
        uint32_t orig_len = 64u + (uint32_t)((i & 0x3Fu) * 16u);
        uint32_t ts_sec = base_sec + (uint32_t)(i / 1000000u);
        uint32_t ts_usec = (uint32_t)(i % 1000000u);

        /* Alternate bidirectional flows across 16 synthetic endpoints */
        if ((i & 1u) == 0u) {
            frame[5] = (uint8_t)(0x02u + flow);
            frame[11] = 0x01u;
            frame[29] = (uint8_t)(10u + flow);
            frame[33] = 1u;
            frame[34] = 0xC0u;
            frame[35] = flow;
            frame[36] = 0x01u;
            frame[37] = 0xBBu;
        } else {
            frame[5] = 0x01u;
            frame[11] = (uint8_t)(0x02u + flow);
            frame[29] = 1u;
            frame[33] = (uint8_t)(10u + flow);
            frame[34] = 0x01u;
            frame[35] = 0xBBu;
            frame[36] = 0xC0u;
            frame[37] = flow;
        }

        uint8_t *dst = outbuf + out_used;
        encode_pcap_rec_hdr(dst, ts_sec, ts_usec, incl_len, orig_len);
        memcpy(dst + 16, frame, incl_len);
        out_used += rec_size;
    }

    if (out_used > 0) {
        (void)write_all(1, outbuf, out_used);
    }
    return 0;
}

static uint32_t detect_linktype(int fd, const char *iface) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    size_t n = strlen(iface);
    if (n >= IFNAMSIZ) {
        return LINKTYPE_ETHERNET;
    }
    memcpy(ifr.ifr_name, iface, n);
    if (ioctl(fd, SIOCGIFHWADDR, &ifr) < 0) {
        return LINKTYPE_ETHERNET;
    }
    unsigned short fam = (unsigned short)ifr.ifr_hwaddr.sa_family;
    if (fam == ARPHRD_PPP_VAL || fam == ARPHRD_NONE_VAL || fam == ARPHRD_TUNNEL_VAL) {
        return LINKTYPE_RAW;
    }
    if (fam == ARPHRD_ETHER_VAL || fam == ARPHRD_LOOPBACK_VAL) {
        return LINKTYPE_ETHERNET;
    }
    return LINKTYPE_ETHERNET;
}

static int run_live_capture(const char *iface, uint32_t snaplen) {
    int is_any = (strcmp(iface, "any") == 0);
    unsigned int ifidx = 0;

    if (!is_any) {
        ifidx = if_nametoindex(iface);
        if (ifidx == 0) {
            return 3;
        }
    }

    int sock_type = is_any ? SOCK_DGRAM : SOCK_RAW;
    int fd = socket(AF_PACKET, sock_type, htons(ETH_P_ALL));
    if (fd < 0) {
        return 4;
    }

    /* Best-effort 2 MiB socket receive buffer to reduce kernel drops under burst traffic. */
    int rcvbuf = 2 * 1024 * 1024;
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    if (!is_any) {
        struct sockaddr_ll sll;
        memset(&sll, 0, sizeof(sll));
        sll.sll_family = AF_PACKET;
        sll.sll_ifindex = (int)ifidx;
        sll.sll_protocol = htons(ETH_P_ALL);
        if (bind(fd, (const struct sockaddr *)&sll, sizeof(sll)) < 0) {
            close(fd);
            return 5;
        }

        /* Best-effort promiscuous mode (matches tcpdump default on L2 interfaces). */
        struct packet_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.mr_ifindex = (int)ifidx;
        mreq.mr_type = PACKET_MR_PROMISC;
        (void)setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    }

    uint32_t linktype = is_any ? LINKTYPE_LINUX_SLL : detect_linktype(fd, iface);
    uint8_t ghdr[24];
    encode_pcap_global_hdr(ghdr, snaplen, linktype);
    if (write_all(1, ghdr, sizeof(ghdr)) != 0) {
        close(fd);
        return 6;
    }

    /* Single contiguous buffer: [16-byte pcaprec_hdr | (optional 16-byte SLL) | payload] */
    size_t max_rec = 16u + (size_t)snaplen;
    uint8_t *rec = (uint8_t *)malloc(max_rec);
    if (rec == NULL) {
        close(fd);
        return 6;
    }

    while (!g_stop) {
        struct sockaddr_ll from;
        memset(&from, 0, sizeof(from));
        socklen_t fromlen = sizeof(from);
        ssize_t orig;

        if (is_any) {
            size_t payload_cap = (snaplen > 16u) ? (size_t)(snaplen - 16u) : 0u;
            orig = recvfrom(
                fd,
                rec + 32,
                payload_cap,
                MSG_TRUNC,
                (struct sockaddr *)&from,
                &fromlen
            );
            if (orig < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            struct timeval tv;
            memset(&tv, 0, sizeof(tv));
            if (gettimeofday(&tv, NULL) != 0) {
                tv.tv_sec = 0;
                tv.tv_usec = 0;
            }

            uint64_t raw_orig = (uint64_t)orig;
            uint32_t orig_clamped = (raw_orig > (uint64_t)(UINT32_MAX - 16u))
                ? (UINT32_MAX - 16u)
                : (uint32_t)raw_orig;
            uint32_t orig_len = orig_clamped + 16u;
            uint32_t incl_len = (orig_len > snaplen) ? snaplen : orig_len;

            /* Synthesize 16-byte Linux cooked v1 (DLT_LINUX_SLL) header */
            uint8_t *sll_hdr = rec + 16;
            memset(sll_hdr, 0, 16);
            if (fromlen >= (socklen_t)offsetof(struct sockaddr_ll, sll_addr)) {
                put_be16(sll_hdr + 0, (uint16_t)from.sll_pkttype);
                put_be16(sll_hdr + 2, (uint16_t)from.sll_hatype);
                uint16_t halen = (from.sll_halen <= 8u) ? (uint16_t)from.sll_halen : 8u;
                put_be16(sll_hdr + 4, halen);
                if (fromlen >= (socklen_t)(offsetof(struct sockaddr_ll, sll_addr) + halen)) {
                    memcpy(sll_hdr + 6, from.sll_addr, halen);
                }
                /* sll_protocol is already in network byte order */
                memcpy(sll_hdr + 14, &from.sll_protocol, 2);
            }

            encode_pcap_rec_hdr(rec, (uint32_t)tv.tv_sec, (uint32_t)tv.tv_usec, incl_len, orig_len);
            if (write_all(1, rec, 16u + (size_t)incl_len) != 0) {
                break;
            }
        } else {
            orig = recv(fd, rec + 16, snaplen, MSG_TRUNC);
            if (orig < 0) {
                if (errno == EINTR) {
                    continue;
                }
                break;
            }
            struct timeval tv;
            memset(&tv, 0, sizeof(tv));
            if (gettimeofday(&tv, NULL) != 0) {
                tv.tv_sec = 0;
                tv.tv_usec = 0;
            }

            uint64_t raw_orig = (uint64_t)orig;
            uint32_t orig_len = (raw_orig > (uint64_t)UINT32_MAX) ? UINT32_MAX : (uint32_t)raw_orig;
            uint32_t incl_len = (orig_len > snaplen) ? snaplen : orig_len;
            encode_pcap_rec_hdr(rec, (uint32_t)tv.tv_sec, (uint32_t)tv.tv_usec, incl_len, orig_len);
            if (write_all(1, rec, 16u + (size_t)incl_len) != 0) {
                break;
            }
        }
    }

    free(rec);
    close(fd);
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    (void)sigaction(SIGTERM, &sa, NULL);
    (void)sigaction(SIGINT, &sa, NULL);

    if (argc < 2) {
        usage();
        return 2;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage();
        return 0;
    }

    if (strcmp(argv[1], "--self-test") == 0) {
        uint64_t count = 1000u;
        uint32_t snaplen = SNAPLEN_DEFAULT;
        if (argc >= 3) {
            if (parse_u64_strict(argv[2], &count) != 0 || count > 10000000u) {
                usage();
                return 2;
            }
        }
        if (argc >= 4) {
            uint64_t raw_snap = 0;
            if (parse_u64_strict(argv[3], &raw_snap) != 0) {
                usage();
                return 2;
            }
            snaplen = clamp_snaplen(raw_snap);
        }
        if (argc > 4) {
            usage();
            return 2;
        }
        return run_self_test(count, snaplen);
    }

    if (argv[1][0] == '\0' || argv[1][0] == '-' || argc > 3) {
        usage();
        return 2;
    }

    uint32_t snaplen = SNAPLEN_DEFAULT;
    if (argc == 3) {
        uint64_t raw_snap = 0;
        if (parse_u64_strict(argv[2], &raw_snap) != 0) {
            usage();
            return 2;
        }
        snaplen = clamp_snaplen(raw_snap);
    }

    return run_live_capture(argv[1], snaplen);
}
