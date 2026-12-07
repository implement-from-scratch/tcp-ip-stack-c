/* ustack: a TCP/IP stack in user space, on a TAP device.
 *
 *   ustack tap0 10.0.0.2 [-l LOSS%]
 *
 * Answers ARP and ping for its address, and echoes UDP and TCP on port 7.
 * With -l, drops that percentage of frames in each direction, to show TCP
 * recovering from loss. Prints its counters when stopped (SIGINT, SIGTERM).
 */
#include "stack.h"
#include "tap.h"

#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop;
static int g_fd;
static int g_loss; /* percent */
static unsigned g_seed;

static long now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int lose(void)
{
    return g_loss > 0 && (int)(rand_r(&g_seed) % 100) < g_loss;
}

static void write_frame(void *ctx, const uint8_t *frame, size_t len)
{
    netstack_t *s = ctx;
    if (lose()) {
        s->stats.dropped++;
        return;
    }
    if (write(g_fd, frame, len) < 0 && errno != EAGAIN) {
        perror("ustack: write");
    }
}

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

int main(int argc, char *argv[])
{
    struct in_addr addr;
    if (argc < 3 || inet_pton(AF_INET, argv[2], &addr) != 1) {
        fprintf(stderr, "Usage: %s TAP_DEVICE IPV4_ADDRESS [-l LOSS_PERCENT]\n", argv[0]);
        return 2;
    }
    if (argc == 5 && strcmp(argv[3], "-l") == 0) {
        g_loss = atoi(argv[4]);
    }
    g_fd = tap_open(argv[1]);
    if (g_fd < 0) {
        perror("ustack: opening the TAP device (are you root?)");
        return 1;
    }
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    g_seed = (unsigned)now_ms();

    /* A locally administered address: the 2 in the first byte marks it as
     * not assigned by a manufacturer. */
    static const uint8_t MAC[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};
    static netstack_t stack;
    stack_init(&stack, ntohl(addr.s_addr), MAC, write_frame, &stack, (uint32_t)now_ms() | 1);
    fprintf(stderr, "ustack: %s on %s\n", argv[2], argv[1]);

    while (!g_stop) {
        struct pollfd p = {.fd = g_fd, .events = POLLIN};
        int ready = poll(&p, 1, 10);
        if (ready > 0) {
            uint8_t frame[2048];
            ssize_t n = read(g_fd, frame, sizeof(frame));
            if (n > 0 && !lose()) {
                stack_input(&stack, frame, (size_t)n, now_ms());
            } else if (n > 0) {
                stack.stats.dropped++;
            }
        } else if (ready < 0 && errno != EINTR) {
            perror("ustack: poll");
            break;
        }
        stack_tick(&stack, now_ms());
    }
    const stack_stats_t *st = &stack.stats;
    printf("frames in %zu, out %zu, dropped %zu\n", st->frames_in, st->frames_out, st->dropped);
    printf(
        "arp replies %zu, pings %zu, udp echoes %zu\n", st->arp_replies, st->pings, st->udp_echoes);
    printf("tcp connections %zu, bytes echoed %zu, retransmissions %zu (fast %zu), resets %zu\n",
           st->connections,
           st->bytes_echoed,
           st->retransmissions,
           st->fast_retransmits,
           st->resets_sent);
    stack_free(&stack);
    close(g_fd);
    return 0;
}
