/*
 * openros-romon-tx — Static L2 MikroTik RoMON (EtherType 0x88BF) raw-frame transmitter.
 *
 * Designed for OpenROS-Karatan (which enforces `#![forbid(unsafe_code)]` in Rust)
 * and compiled by default with FTLC into a zero-dependency static x86-64 ELF.
 *
 * Modes:
 *   openros-romon-tx <iface>
 *       Legacy one-shot mode: reads one raw Ethernet frame (14..2048 bytes) from
 *       stdin and transmits it on <iface> via AF_PACKET / SOCK_RAW.
 *
 *   openros-romon-tx --stream <iface>
 *       Persistent streaming mode: opens the AF_PACKET socket once and loops
 *       reading length-prefixed `[u16_be len][raw_frame]` records from stdin,
 *       transmitting each frame with zero fork+exec overhead and exiting 0 on EOF.
 *
 * Exit codes:
 *   0  Success / clean EOF / --help
 *   2  Invalid command-line arguments
 *   3  Interface not found
 *   4  Invalid or truncated frame (length < 14 or > 2048, or short read)
 *   5  Failed to open AF_PACKET raw socket
 *   6  Failed to transmit frame via sendto()
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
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
/* Minimal Linux x86-64 ABI definition when <netpacket/packet.h> is absent (e.g. FTLC). */
struct sockaddr_ll {
    unsigned short sll_family;
    unsigned short sll_protocol;
    int            sll_ifindex;
    unsigned short sll_hatype;
    unsigned char  sll_pkttype;
    unsigned char  sll_halen;
    unsigned char  sll_addr[8];
};
#endif

#ifndef AF_PACKET
#define AF_PACKET 17
#endif

#define ROMON_ETHERTYPE 0x88BFu
#define ROMON_MIN_FRAME 14u
#define ROMON_MAX_FRAME 2048u

static void usage(void) {
    static const char msg[] =
        "Usage:\n"
        "  openros-romon-tx <iface>           Send one raw RoMON frame from stdin\n"
        "  openros-romon-tx --stream <iface>  Stream [u16_be len][frame] records from stdin\n"
        "  openros-romon-tx --help            Show this help\n";
    ssize_t ignored = write(2, msg, sizeof(msg) - 1);
    (void)ignored;
}

/*
 * Read exactly `len` bytes from `fd`.
 * Returns:
 *   1  if all `len` bytes were read
 *   0  on clean EOF before any byte was read (only when `allow_clean_eof` is non-zero)
 *  -1  on unexpected EOF (partial record) or read error
 */
static int read_exact(int fd, uint8_t *buf, size_t len, int allow_clean_eof) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (n == 0) {
            if (off == 0 && allow_clean_eof) {
                return 0;
            }
            return -1;
        }
        off += (size_t)n;
    }
    return 1;
}

static int send_frame(int fd, unsigned int ifidx, const uint8_t *frame, size_t len) {
    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family = AF_PACKET;
    sll.sll_ifindex = (int)ifidx;
    sll.sll_protocol = htons(ROMON_ETHERTYPE);
    sll.sll_halen = 6;
    memcpy(sll.sll_addr, frame, 6);

    for (;;) {
        ssize_t sent = sendto(fd, frame, len, 0, (const struct sockaddr *)&sll, sizeof(sll));
        if (sent < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        return ((size_t)sent == len) ? 0 : -1;
    }
}

static int run_oneshot(const char *iface) {
    unsigned int ifidx = if_nametoindex(iface);
    if (ifidx == 0) {
        return 3;
    }

    uint8_t buf[ROMON_MAX_FRAME + 1];
    size_t total = 0;
    while (total < sizeof(buf)) {
        ssize_t n = read(0, buf + total, sizeof(buf) - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 4;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    if (total < ROMON_MIN_FRAME || total > ROMON_MAX_FRAME) {
        return 4;
    }

    int fd = socket(AF_PACKET, SOCK_RAW, htons(ROMON_ETHERTYPE));
    if (fd < 0) {
        return 5;
    }
    int rc = send_frame(fd, ifidx, buf, total);
    close(fd);
    return (rc == 0) ? 0 : 6;
}

static int run_stream(const char *iface) {
    unsigned int ifidx = if_nametoindex(iface);
    if (ifidx == 0) {
        return 3;
    }

    int fd = -1;
    uint8_t hdr[2];
    uint8_t buf[ROMON_MAX_FRAME];

    for (;;) {
        int r = read_exact(0, hdr, sizeof(hdr), 1);
        if (r == 0) {
            break; /* Clean EOF */
        }
        if (r < 0) {
            if (fd >= 0) {
                close(fd);
            }
            return 4;
        }

        uint16_t frame_len = (uint16_t)(((uint16_t)hdr[0] << 8) | (uint16_t)hdr[1]);
        if (frame_len < ROMON_MIN_FRAME || frame_len > ROMON_MAX_FRAME) {
            if (fd >= 0) {
                close(fd);
            }
            return 4;
        }

        if (read_exact(0, buf, frame_len, 0) != 1) {
            if (fd >= 0) {
                close(fd);
            }
            return 4;
        }

        /* Open the AF_PACKET raw socket once on first valid frame and reuse it. */
        if (fd < 0) {
            fd = socket(AF_PACKET, SOCK_RAW, htons(ROMON_ETHERTYPE));
            if (fd < 0) {
                return 5;
            }
        }

        if (send_frame(fd, ifidx, buf, frame_len) != 0) {
            close(fd);
            return 6;
        }
    }

    if (fd >= 0) {
        close(fd);
    }
    return 0;
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);

    if (argc < 2) {
        usage();
        return 2;
    }

    if (strcmp(argv[1], "--help") == 0 || strcmp(argv[1], "-h") == 0) {
        usage();
        return 0;
    }

    if (strcmp(argv[1], "--stream") == 0) {
        if (argc != 3 || argv[2][0] == '\0' || argv[2][0] == '-') {
            usage();
            return 2;
        }
        return run_stream(argv[2]);
    }

    if (argc != 2 || argv[1][0] == '\0' || argv[1][0] == '-') {
        usage();
        return 2;
    }

    return run_oneshot(argv[1]);
}
