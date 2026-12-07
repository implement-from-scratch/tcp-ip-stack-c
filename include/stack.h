#ifndef STACK_H
#define STACK_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/*
 * A TCP/IP stack for one Ethernet interface, as a pure state machine: it
 * is given frames that arrived (stack_input) and the time (stack_tick),
 * and it hands the frames it wants sent to an output function. It never
 * reads a clock or a device, so tests can drive it with made-up frames.
 *
 *   frame -> stack_input -> Ethernet --> ARP: answer requests for our address
 *                                    \-> IPv4 --> ICMP: echo (ping)
 *                                             +-> UDP:  echo on port 7
 *                                             +-> TCP:  echo on port 7
 *
 * It serves one address, and talks to hosts on the same network only
 * (there is no routing table).
 */

#define ARP_CACHE 16
#define MAX_CONNS 64
#define TCP_BUF 65536
#define ECHO_PORT 7

typedef enum {
    TCP_CLOSED,
    TCP_SYN_RCVD,
    TCP_ESTABLISHED,
    TCP_CLOSE_WAIT,
    TCP_LAST_ACK
} tcp_state_t;

#define OOO_SLOTS 32 /* segments kept when they arrive ahead of a gap */

/* A segment that arrived after a gap, waiting for the gap to be filled. */
typedef struct {
    bool used;
    bool fin;
    uint32_t seq;
    uint16_t len;
    uint8_t data[1500];
} ooo_segment_t;

/* One TCP connection: a transmission control block. Sequence numbers are
 * 32-bit and wrap around; the names follow RFC 793. */
typedef struct {
    tcp_state_t state;
    uint32_t remote_ip;
    uint16_t remote_port;
    uint16_t local_port;

    /* Sending. tx holds the bytes from snd_una on: first the ones sent but
     * not acknowledged, then the ones not sent yet. */
    uint32_t iss;     /* our initial sequence number */
    uint32_t snd_una; /* oldest unacknowledged */
    uint32_t snd_nxt; /* next to send (moves back when retransmitting) */
    uint32_t snd_max; /* highest sequence number sent so far, plus one */
    uint32_t snd_wnd; /* the peer's receive window */
    uint16_t mss;     /* largest segment the peer accepts */
    uint8_t tx[TCP_BUF];
    uint32_t tx_len;
    bool close_requested; /* send a FIN after the data in tx */
    bool fin_acked;

    /* Receiving. rx holds bytes received in order and not yet consumed. */
    uint32_t rcv_nxt; /* next expected */
    uint8_t rx[TCP_BUF];
    uint32_t rx_len;
    bool fin_received;
    uint32_t last_window; /* the window in our last segment */
    ooo_segment_t ooo[OOO_SLOTS];

    /* Retransmission (RFC 6298). */
    long rto_deadline; /* 0: the timer is off */
    int rto;           /* ms */
    int srtt;          /* smoothed round-trip time, ms; 0 before the first sample */
    int rttvar;
    bool timing; /* measuring the round trip of the segment ending at rtt_seq */
    uint32_t rtt_seq;
    long rtt_start;
    int retries;
    int dupacks;
} tcb_t;

typedef struct {
    uint32_t ip;
    uint8_t mac[6];
} arp_entry_t;

typedef struct {
    size_t frames_in, frames_out, dropped;
    size_t arp_replies, pings, udp_echoes;
    size_t connections, resets_sent, retransmissions, fast_retransmits;
    size_t bytes_echoed;
} stack_stats_t;

typedef void (*output_fn)(void *ctx, const uint8_t *frame, size_t len);

typedef struct {
    uint32_t ip;
    uint8_t mac[6];
    long now; /* ms, from the last stack_input or stack_tick */
    output_fn output;
    void *output_ctx;
    uint32_t rng;
    uint16_t ip_id;
    arp_entry_t arp[ARP_CACHE];
    int arp_next; /* the slot to replace next */
    tcb_t *conns[MAX_CONNS];
    stack_stats_t stats;
} netstack_t;

void stack_init(netstack_t *s,
                uint32_t ip,
                const uint8_t mac[6],
                output_fn out,
                void *ctx,
                uint32_t seed);
void stack_free(netstack_t *s);

/* Handles one received Ethernet frame. */
void stack_input(netstack_t *s, const uint8_t *frame, size_t len, long now);

/* Runs timers: TCP retransmissions. Call often (every 10 ms or so). */
void stack_tick(netstack_t *s, long now);

/* Sends an IPv4 packet: payload is everything after the IP header. Used
 * by the protocols above IP. Returns 0, or -1 if the destination's MAC
 * address is not known yet (an ARP request has been sent instead). */
int ip_send(netstack_t *s, uint32_t dst, uint8_t proto, const uint8_t *payload, size_t len);

/* TCP's part (src/tcp.c). */
void tcp_input(netstack_t *s, uint32_t src, uint32_t dst, const uint8_t *seg, size_t len);
void tcp_poll(netstack_t *s); /* timers, the echo service, and sending what can be sent */

#endif /* STACK_H */
