/*
 * openros-rawio — Static multi-call L2/L3 raw-socket & TAP helper for OpenROS-Karatan.
 *
 * Subcommands:
 *   openros-rawio vrrp <iface>
 *       IP protocol 112 (VRRP) multicast 224.0.0.18 bidirectional relay.
 *       Streams `[u16_be len][vrrp_payload]` between stdin/stdout and raw socket
 *       using poll() (strips IPv4 header on RX; sets TTL=255 and MCAST_LOOP=0).
 *
 *   openros-rawio l2 <iface> <ethertype_hex> [mcast_mac]
 *       Generic L2 AF_PACKET raw-socket bidirectional relay framed as
 *       `[u16_be len][eth_frame]` on stdin/stdout (e.g. RSTP `0000` with
 *       `01:80:C2:00:00:00` or MVRP `88F5` with `01:80:C2:00:00:21`).
 *
 *   openros-rawio eoip <tap_name> <remote_ipv4> <tunnel_id> [local_ipv4]
 *       Direct C hot-path `/dev/net/tun` TAP <-> IP-proto-47 MikroTik EoIPv4
 *       forwarder (`[0x20, 0x01, 0x64, 0x00, len_be16, tid_le16] + eth_frame`)
 *       using poll() without crossing the Rust process boundary per packet.
 *
 *   openros-rawio --bench-eoip [count]
 *       Unprivileged micro-benchmark exercising the exact EoIPv4 encap/decap
 *       routines for `count` frames (default 1000000) and printing elapsed ns
 *       and throughput for `native/bench-ftlc.sh`.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#if defined(__has_include)
#  if __has_include(<netpacket/packet.h>)
#    include <netpacket/packet.h>
#    define OPENROS_HAVE_NETPACKET_H 1
#  endif
#  if __has_include(<linux/if_tun.h>)
#    include <linux/if_tun.h>
#    define OPENROS_HAVE_IF_TUN_H 1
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

#ifndef OPENROS_HAVE_IF_TUN_H
#ifndef IFF_TAP
#define IFF_TAP 0x0002
#endif
#ifndef IFF_NO_PI
#define IFF_NO_PI 0x1000
#endif
#ifndef TUNSETIFF
#define TUNSETIFF 0x400454caUL
#endif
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
#ifndef PACKET_MR_MULTICAST
#define PACKET_MR_MULTICAST 0
#endif
#ifndef ETH_P_ALL
#define ETH_P_ALL 0x0003u
#endif

#define VRRP_IP_PROTO 112
#define VRRP_MCAST_IP "224.0.0.18"
#define EOIP_IP_PROTO 47
#define EOIP_HDR_LEN  8u
#define MAX_FRAME_LEN 2048u

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void usage(void) {
    static const char msg[] =
        "Usage:\n"
        "  openros-rawio vrrp <iface>\n"
        "  openros-rawio l2 <iface> <ethertype_hex> [mcast_mac]\n"
        "  openros-rawio eoip <tap_name> <remote_ipv4> <tunnel_id> [local_ipv4]\n"
        "  openros-rawio --bench-eoip [count]\n"
        "  openros-rawio --help\n";
    ssize_t ignored = write(2, msg, sizeof(msg) - 1);
    (void)ignored;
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

static int write_framed_stdout(const uint8_t *payload, size_t len) {
    if (len == 0 || len > 65535u) {
        return 0;
    }
    uint8_t out[2 + MAX_FRAME_LEN];
    if (len > MAX_FRAME_LEN) {
        return 0;
    }
    out[0] = (uint8_t)((len >> 8) & 0xFFu);
    out[1] = (uint8_t)(len & 0xFFu);
    memcpy(out + 2, payload, len);
    return write_all(1, out, 2u + len);
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (c - 'A');
    }
    return -1;
}

static int parse_mac(const char *s, uint8_t out[6]) {
    if (s == NULL || strlen(s) != 17) {
        return -1;
    }
    for (int i = 0; i < 6; i++) {
        int hi = hex_nibble(s[i * 3]);
        int lo = hex_nibble(s[i * 3 + 1]);
        if (hi < 0 || lo < 0) {
            return -1;
        }
        if (i < 5 && s[i * 3 + 2] != ':') {
            return -1;
        }
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static int parse_u16_hex(const char *s, uint16_t *out) {
    if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long v = strtoul(s, &end, 16);
    if (errno != 0 || end == s || *end != '\0' || v > 0xFFFFul) {
        return -1;
    }
    *out = (uint16_t)v;
    return 0;
}

static int parse_u64_dec(const char *s, uint64_t *out) {
    if (s == NULL || s[0] == '\0' || s[0] == '-' || s[0] == '+') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0') {
        return -1;
    }
    *out = (uint64_t)v;
    return 0;
}

/* Incremental non-blocking-friendly stdin frame accumulator for poll() loops. */
struct stdin_framer {
    uint8_t buf[2 + MAX_FRAME_LEN];
    size_t  used;
};

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

/* ---- Subcommand 1: VRRP (IP proto 112, multicast 224.0.0.18) ---- */

static int cmd_vrrp(const char *iface) {
    size_t iface_len = strlen(iface);
    if (iface_len == 0 || iface_len >= IFNAMSIZ) {
        return 2;
    }
    unsigned int ifidx = if_nametoindex(iface);
    if (ifidx == 0) {
        return 3;
    }

    int sock = socket(AF_INET, SOCK_RAW, VRRP_IP_PROTO);
    if (sock < 0) {
        return 4;
    }

    if (setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, iface, (socklen_t)(iface_len + 1)) < 0) {
        close(sock);
        return 5;
    }

    struct in_addr mcast_addr;
    memset(&mcast_addr, 0, sizeof(mcast_addr));
    if (inet_pton(AF_INET, VRRP_MCAST_IP, &mcast_addr) != 1) {
        close(sock);
        return 5;
    }

    struct ip_mreqn mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_multiaddr = mcast_addr;
    mreq.imr_address.s_addr = htonl(INADDR_ANY);
    mreq.imr_ifindex = (int)ifidx;
    if (setsockopt(sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq)) < 0) {
        close(sock);
        return 5;
    }
    (void)setsockopt(sock, IPPROTO_IP, IP_MULTICAST_IF, &mreq, sizeof(mreq));

    int ttl = 255;
    (void)setsockopt(sock, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof(ttl));
    int loop = 0;
    (void)setsockopt(sock, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));

    (void)set_nonblock(0);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr = mcast_addr;

    struct stdin_framer framer;
    framer.used = 0;

    uint8_t rx_buf[MAX_FRAME_LEN + 64];
    struct pollfd pfds[2];
    pfds[0].fd = 0;
    pfds[0].events = POLLIN;
    pfds[1].fd = sock;
    pfds[1].events = POLLIN;

    while (!g_stop) {
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if ((pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            break;
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            ssize_t n = recv(sock, rx_buf, sizeof(rx_buf), 0);
            if (n > 20) {
                size_t ihl = (size_t)(rx_buf[0] & 0x0Fu) * 4u;
                if (ihl >= 20u && (size_t)n > ihl) {
                    size_t plen = (size_t)n - ihl;
                    if (write_framed_stdout(rx_buf + ihl, plen) != 0) {
                        break;
                    }
                }
            }
        }

        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            ssize_t n = read(0, framer.buf + framer.used, sizeof(framer.buf) - framer.used);
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    break;
                }
            } else if (n == 0) {
                break; /* Stdin EOF -> clean exit */
            } else {
                framer.used += (size_t)n;
                while (framer.used >= 2u) {
                    uint16_t flen = (uint16_t)(((uint16_t)framer.buf[0] << 8) | (uint16_t)framer.buf[1]);
                    if (flen == 0u || flen > MAX_FRAME_LEN) {
                        close(sock);
                        return 4;
                    }
                    if (framer.used < 2u + (size_t)flen) {
                        break;
                    }
                    (void)sendto(
                        sock,
                        framer.buf + 2,
                        flen,
                        0,
                        (const struct sockaddr *)&dst,
                        sizeof(dst)
                    );
                    size_t consumed = 2u + (size_t)flen;
                    size_t rem = framer.used - consumed;
                    if (rem > 0) {
                        memmove(framer.buf, framer.buf + consumed, rem);
                    }
                    framer.used = rem;
                }
            }
        }
    }

    close(sock);
    return 0;
}

/* ---- Subcommand 2: Generic L2 raw socket (RSTP, MVRP, etc.) ---- */

static int cmd_l2(const char *iface, const char *et_hex, const char *mcast_str) {
    unsigned int ifidx = if_nametoindex(iface);
    if (ifidx == 0) {
        return 3;
    }

    uint16_t ethertype = 0;
    if (parse_u16_hex(et_hex, &ethertype) != 0) {
        return 2;
    }

    int has_mcast = 0;
    uint8_t mcast[6];
    if (mcast_str != NULL) {
        if (parse_mac(mcast_str, mcast) != 0) {
            return 2;
        }
        has_mcast = 1;
    }

    /* EtherType 0000 represents IEEE 802.3 LLC frames (e.g. RSTP BPDUs): bind ETH_P_ALL. */
    uint16_t bind_proto = (ethertype == 0u) ? (uint16_t)ETH_P_ALL : ethertype;
    int sock = socket(AF_PACKET, SOCK_RAW, htons(bind_proto));
    if (sock < 0) {
        return 4;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = (int)ifidx;
    sll.sll_protocol = htons(bind_proto);
    if (bind(sock, (const struct sockaddr *)&sll, sizeof(sll)) < 0) {
        close(sock);
        return 5;
    }

    if (has_mcast) {
        struct packet_mreq mreq;
        memset(&mreq, 0, sizeof(mreq));
        mreq.mr_ifindex = (int)ifidx;
        mreq.mr_type = PACKET_MR_MULTICAST;
        mreq.mr_alen = 6;
        memcpy(mreq.mr_address, mcast, 6);
        (void)setsockopt(sock, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
    }

    (void)set_nonblock(0);

    struct stdin_framer framer;
    framer.used = 0;

    uint8_t rx_buf[MAX_FRAME_LEN];
    struct pollfd pfds[2];
    pfds[0].fd = 0;
    pfds[0].events = POLLIN;
    pfds[1].fd = sock;
    pfds[1].events = POLLIN;

    while (!g_stop) {
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if ((pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            break;
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            ssize_t n = recv(sock, rx_buf, sizeof(rx_buf), 0);
            if (n >= 14) {
                int accept_frame = 1;
                if (ethertype == 0u) {
                    /* Filter ETH_P_ALL stream to 802.3 LLC (<= 1500) and optional dst multicast MAC */
                    uint16_t len_or_et = (uint16_t)(((uint16_t)rx_buf[12] << 8) | (uint16_t)rx_buf[13]);
                    if (len_or_et > 1500u) {
                        accept_frame = 0;
                    } else if (has_mcast && memcmp(rx_buf, mcast, 6) != 0) {
                        accept_frame = 0;
                    }
                }
                if (accept_frame) {
                    if (write_framed_stdout(rx_buf, (size_t)n) != 0) {
                        break;
                    }
                }
            }
        }

        if ((pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
            ssize_t n = read(0, framer.buf + framer.used, sizeof(framer.buf) - framer.used);
            if (n < 0) {
                if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    break;
                }
            } else if (n == 0) {
                break;
            } else {
                framer.used += (size_t)n;
                while (framer.used >= 2u) {
                    uint16_t flen = (uint16_t)(((uint16_t)framer.buf[0] << 8) | (uint16_t)framer.buf[1]);
                    if (flen < 14u || flen > MAX_FRAME_LEN) {
                        close(sock);
                        return 4;
                    }
                    if (framer.used < 2u + (size_t)flen) {
                        break;
                    }
                    const uint8_t *frame = framer.buf + 2;
                    struct sockaddr_ll tx_sll;
                    memset(&tx_sll, 0, sizeof(tx_sll));
                    tx_sll.sll_family = AF_PACKET;
                    tx_sll.sll_ifindex = (int)ifidx;
                    uint16_t tx_proto = ethertype;
                    if (tx_proto == 0u) {
                        tx_proto = (uint16_t)(((uint16_t)frame[12] << 8) | (uint16_t)frame[13]);
                    }
                    tx_sll.sll_protocol = htons(tx_proto);
                    tx_sll.sll_halen = 6;
                    memcpy(tx_sll.sll_addr, frame, 6);
                    (void)sendto(
                        sock,
                        frame,
                        flen,
                        0,
                        (const struct sockaddr *)&tx_sll,
                        sizeof(tx_sll)
                    );
                    size_t consumed = 2u + (size_t)flen;
                    size_t rem = framer.used - consumed;
                    if (rem > 0) {
                        memmove(framer.buf, framer.buf + consumed, rem);
                    }
                    framer.used = rem;
                }
            }
        }
    }

    close(sock);
    return 0;
}

/* ---- EoIPv4 hot-path encap/decap codec (shared between live forwarder & --bench-eoip) ---- */

#if defined(__GNUC__) || defined(__clang__) || defined(__FTLC__)
#define OPENROS_NOINLINE __attribute__((noinline))
#else
#define OPENROS_NOINLINE
#endif

static OPENROS_NOINLINE size_t eoip_encap_v4(
    uint8_t *dst,
    size_t dst_cap,
    uint16_t tunnel_id,
    const uint8_t *eth_frame,
    size_t eth_len
) {
    if (eth_len < 14u || eth_len > 65535u || EOIP_HDR_LEN + eth_len > dst_cap) {
        return 0;
    }
    /* MikroTik EoIPv4 header: [0x20, 0x01, 0x64, 0x00, len_be16, tid_le16] */
    dst[0] = 0x20u;
    dst[1] = 0x01u;
    dst[2] = 0x64u;
    dst[3] = 0x00u;
    dst[4] = (uint8_t)((eth_len >> 8) & 0xFFu);
    dst[5] = (uint8_t)(eth_len & 0xFFu);
    dst[6] = (uint8_t)(tunnel_id & 0xFFu);
    dst[7] = (uint8_t)((tunnel_id >> 8) & 0xFFu);
    memcpy(dst + EOIP_HDR_LEN, eth_frame, eth_len);
    return EOIP_HDR_LEN + eth_len;
}

static OPENROS_NOINLINE const uint8_t *eoip_decap_v4(
    const uint8_t *pkt,
    size_t pkt_len,
    uint16_t expected_tid,
    size_t *out_eth_len
) {
    const uint8_t *gre = pkt;
    size_t gre_len = pkt_len;

    /* Strip outer IPv4 header if delivered from AF_INET / SOCK_RAW IPPROTO_GRE */
    if (pkt_len >= 28u && ((pkt[0] >> 4) == 4u) && pkt[9] == EOIP_IP_PROTO) {
        size_t ihl = (size_t)(pkt[0] & 0x0Fu) * 4u;
        if (ihl < 20u || pkt_len < ihl + EOIP_HDR_LEN) {
            return NULL;
        }
        gre = pkt + ihl;
        gre_len = pkt_len - ihl;
    } else if (pkt_len < EOIP_HDR_LEN) {
        return NULL;
    }

    if (gre[0] != 0x20u || gre[1] != 0x01u || gre[2] != 0x64u || gre[3] != 0x00u) {
        return NULL;
    }

    uint16_t frame_len = (uint16_t)(((uint16_t)gre[4] << 8) | (uint16_t)gre[5]);
    uint16_t tid = (uint16_t)((uint16_t)gre[6] | ((uint16_t)gre[7] << 8));
    if (tid != expected_tid || frame_len < 14u || EOIP_HDR_LEN + (size_t)frame_len > gre_len) {
        return NULL;
    }

    *out_eth_len = (size_t)frame_len;
    return gre + EOIP_HDR_LEN;
}

/* ---- Subcommand 3: EoIPv4 TAP <-> IP-proto-47 forwarder ---- */

static int cmd_eoip(
    const char *tap_name,
    const char *remote_ip_str,
    const char *tid_str,
    const char *local_ip_str
) {
    size_t name_len = strlen(tap_name);
    if (name_len == 0 || name_len >= IFNAMSIZ) {
        return 2;
    }

    struct in_addr remote_ip;
    if (inet_pton(AF_INET, remote_ip_str, &remote_ip) != 1) {
        return 2;
    }

    uint64_t tid64 = 0;
    if (parse_u64_dec(tid_str, &tid64) != 0 || tid64 > 65535u) {
        return 2;
    }
    uint16_t tunnel_id = (uint16_t)tid64;

    struct in_addr local_ip;
    int has_local = 0;
    memset(&local_ip, 0, sizeof(local_ip));
    if (local_ip_str != NULL) {
        if (inet_pton(AF_INET, local_ip_str, &local_ip) != 1) {
            return 2;
        }
        has_local = 1;
    }

    int tun_fd = open("/dev/net/tun", O_RDWR);
    if (tun_fd < 0) {
        return 3;
    }

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    ifr.ifr_flags = (short)(IFF_TAP | IFF_NO_PI);
    memcpy(ifr.ifr_name, tap_name, name_len);
    if (ioctl(tun_fd, TUNSETIFF, &ifr) < 0) {
        close(tun_fd);
        return 3;
    }

    int raw_fd = socket(AF_INET, SOCK_RAW, EOIP_IP_PROTO);
    if (raw_fd < 0) {
        close(tun_fd);
        return 4;
    }

    if (has_local) {
        struct sockaddr_in laddr;
        memset(&laddr, 0, sizeof(laddr));
        laddr.sin_family = AF_INET;
        laddr.sin_addr = local_ip;
        if (bind(raw_fd, (const struct sockaddr *)&laddr, sizeof(laddr)) < 0) {
            close(raw_fd);
            close(tun_fd);
            return 5;
        }
    }

    struct sockaddr_in raddr;
    memset(&raddr, 0, sizeof(raddr));
    raddr.sin_family = AF_INET;
    raddr.sin_addr = remote_ip;

    uint8_t tap_buf[MAX_FRAME_LEN];
    uint8_t encap_buf[EOIP_HDR_LEN + MAX_FRAME_LEN];
    uint8_t rx_buf[64 + EOIP_HDR_LEN + MAX_FRAME_LEN];

    struct pollfd pfds[2];
    pfds[0].fd = tun_fd;
    pfds[0].events = POLLIN;
    pfds[1].fd = raw_fd;
    pfds[1].events = POLLIN;

    while (!g_stop) {
        int pr = poll(pfds, 2, -1);
        if (pr < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if ((pfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0
            || (pfds[1].revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
            break;
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            ssize_t n = read(tun_fd, tap_buf, sizeof(tap_buf));
            if (n >= 14) {
                size_t elen = eoip_encap_v4(encap_buf, sizeof(encap_buf), tunnel_id, tap_buf, (size_t)n);
                if (elen > 0) {
                    (void)sendto(
                        raw_fd,
                        encap_buf,
                        elen,
                        0,
                        (const struct sockaddr *)&raddr,
                        sizeof(raddr)
                    );
                }
            }
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            struct sockaddr_in from;
            memset(&from, 0, sizeof(from));
            socklen_t fromlen = sizeof(from);
            ssize_t n = recvfrom(raw_fd, rx_buf, sizeof(rx_buf), 0, (struct sockaddr *)&from, &fromlen);
            if (n > 28 && fromlen >= (socklen_t)sizeof(from) && from.sin_addr.s_addr == remote_ip.s_addr) {
                size_t eth_len = 0;
                const uint8_t *eth = eoip_decap_v4(rx_buf, (size_t)n, tunnel_id, &eth_len);
                if (eth != NULL && eth_len >= 14u) {
                    ssize_t w = write(tun_fd, eth, eth_len);
                    (void)w;
                }
            }
        }
    }

    close(raw_fd);
    close(tun_fd);
    return 0;
}

/* ---- Subcommand 4: Unprivileged EoIPv4 encap/decap micro-benchmark ---- */

static int cmd_bench_eoip(uint64_t count) {
    uint8_t eth_in[64];
    if (count > UINT64_MAX / (uint64_t)sizeof(eth_in)) {
        return 2;
    }
    for (size_t i = 0; i < sizeof(eth_in); i++) {
        eth_in[i] = (uint8_t)(i * 7u + 3u);
    }
    eth_in[12] = 0x08u;
    eth_in[13] = 0x00u;

    /* Simulated IPv4 + EoIPv4 packet buffer (20B outer IPv4 + 8B EoIPv4 + 64B Ethernet) */
    uint8_t pkt[20 + EOIP_HDR_LEN + 64];
    memset(pkt, 0, 20);
    pkt[0] = 0x45u;
    pkt[9] = EOIP_IP_PROTO;

    const uint16_t tid = 1042u;
    uint64_t csum = 0;

    struct timespec t0;
    struct timespec t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);

    for (uint64_t i = 0; i < count; i++) {
        /* Mutate payload slightly each iteration to prevent hoisting across iterations */
        eth_in[14] = (uint8_t)(i & 0xFFu);
        eth_in[15] = (uint8_t)((i >> 8) & 0xFFu);

        size_t elen = eoip_encap_v4(pkt + 20, sizeof(pkt) - 20u, tid, eth_in, sizeof(eth_in));
        if (elen == 0) {
            return 1;
        }

        size_t dec_len = 0;
        const uint8_t *dec = eoip_decap_v4(pkt, 20u + elen, tid, &dec_len);
        if (dec == NULL || dec_len != sizeof(eth_in)) {
            return 1;
        }
        csum += (uint64_t)dec[0] + (uint64_t)dec[14] + (uint64_t)dec[15] + (uint64_t)dec[63];
    }

    clock_gettime(CLOCK_MONOTONIC, &t1);

    uint64_t ns0 = (uint64_t)t0.tv_sec * 1000000000ULL + (uint64_t)t0.tv_nsec;
    uint64_t ns1 = (uint64_t)t1.tv_sec * 1000000000ULL + (uint64_t)t1.tv_nsec;
    uint64_t elapsed_ns = (ns1 > ns0) ? (ns1 - ns0) : 1ULL;
    uint64_t total_bytes = count * (uint64_t)sizeof(eth_in);
    double secs = (double)elapsed_ns / 1e9;
    double mfps = ((double)count / secs) / 1e6;
    double gbps = (((double)total_bytes * 8.0) / secs) / 1e9;

    printf(
        "eoip_bench frames=%llu bytes=%llu elapsed_ns=%llu mfps=%.2f gbps=%.2f csum=0x%016llx\n",
        (unsigned long long)count,
        (unsigned long long)total_bytes,
        (unsigned long long)elapsed_ns,
        mfps,
        gbps,
        (unsigned long long)csum
    );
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

    if (strcmp(argv[1], "--bench-eoip") == 0) {
        uint64_t count = 1000000u;
        if (argc == 3) {
            if (parse_u64_dec(argv[2], &count) != 0) {
                usage();
                return 2;
            }
        } else if (argc > 3) {
            usage();
            return 2;
        }
        return cmd_bench_eoip(count);
    }

    if (strcmp(argv[1], "vrrp") == 0) {
        if (argc != 3 || argv[2][0] == '\0' || argv[2][0] == '-') {
            usage();
            return 2;
        }
        return cmd_vrrp(argv[2]);
    }

    if (strcmp(argv[1], "l2") == 0) {
        if ((argc != 4 && argc != 5) || argv[2][0] == '\0' || argv[2][0] == '-') {
            usage();
            return 2;
        }
        return cmd_l2(argv[2], argv[3], (argc == 5) ? argv[4] : NULL);
    }

    if (strcmp(argv[1], "eoip") == 0) {
        if ((argc != 5 && argc != 6) || argv[2][0] == '\0' || argv[2][0] == '-') {
            usage();
            return 2;
        }
        return cmd_eoip(argv[2], argv[3], argv[4], (argc == 6) ? argv[5] : NULL);
    }

    usage();
    return 2;
}
