/*
 * openros-romon-rx — Static L2 MikroTik RoMON (EtherType 0x88BF) raw-frame receiver.
 *
 * Binds AF_PACKET / SOCK_RAW (EtherType 0x88BF) to <iface>, joins multicast
 * group 01:80:C2:00:88:BF, and streams unbuffered `[u16_be len][raw_frame]`
 * records to stdout for consumption by `crates/openros-daemons/src/romon.rs`.
 *
 * Exit codes:
 *   0  Clean shutdown (SIGTERM/SIGINT or closed stdout pipe) / --help
 *   2  Invalid command-line arguments
 *   3  Interface not found
 *   4  Failed to open AF_PACKET raw socket
 *   5  Failed to bind socket to interface
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#if defined(__has_include)
#  if __has_include(<netpacket/packet.h>)
#    include <netpacket/packet.h>
#    define OPENROS_HAVE_NETPACKET_H 1
#  endif
#endif

#ifndef OPENROS_HAVE_NETPACKET_H
/* Minimal Linux x86-64 ABI definitions when <netpacket/packet.h> is absent (e.g. FTLC). */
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
#ifndef PACKET_MR_MULTICAST
#define PACKET_MR_MULTICAST 0
#endif
#ifndef MSG_TRUNC
#define MSG_TRUNC 0x20
#endif

#define ROMON_ETHERTYPE 0x88BFu
#define ROMON_MIN_FRAME 14u
#define ROMON_MAX_FRAME 2048u

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void usage(void) {
    static const char msg[] =
        "Usage:\n"
        "  openros-romon-rx <iface>  Stream [u16_be len][frame] RoMON packets to stdout\n"
        "  openros-romon-rx --help   Show this help\n";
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
    if (argc != 2 || argv[1][0] == '\0' || argv[1][0] == '-') {
        usage();
        return 2;
    }

    unsigned int ifidx = if_nametoindex(argv[1]);
    if (ifidx == 0) {
        return 3;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ROMON_ETHERTYPE));
    if (fd < 0) {
        return 4;
    }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = (int)ifidx;
    sll.sll_protocol = htons(ROMON_ETHERTYPE);
    if (bind(fd, (const struct sockaddr *)&sll, sizeof(sll)) < 0) {
        close(fd);
        return 5;
    }

    struct packet_mreq mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.mr_ifindex = (int)ifidx;
    mreq.mr_type = PACKET_MR_MULTICAST;
    mreq.mr_alen = 6;
    static const uint8_t mcast[6] = {0x01, 0x80, 0xC2, 0x00, 0x88, 0xBF};
    memcpy(mreq.mr_address, mcast, 6);
    (void)setsockopt(fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq, sizeof(mreq));

    uint8_t buf[2 + ROMON_MAX_FRAME];
    while (!g_stop) {
        ssize_t n = recv(fd, buf + 2, ROMON_MAX_FRAME, MSG_TRUNC);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (n == 0) {
            break;
        }
        size_t flen = (size_t)n;
        if (flen < ROMON_MIN_FRAME || flen > ROMON_MAX_FRAME) {
            continue;
        }
        buf[0] = (uint8_t)((flen >> 8) & 0xFFu);
        buf[1] = (uint8_t)(flen & 0xFFu);
        if (write_all(1, buf, 2 + flen) != 0) {
            break;
        }
    }

    close(fd);
    return 0;
}
