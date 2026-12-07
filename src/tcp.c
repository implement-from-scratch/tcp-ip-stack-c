#include "net.h"
#include "stack.h"

#include <stdlib.h>
#include <string.h>

/*
 * TCP (RFC 793, with RFC 6298 retransmission timing and RFC 5681 fast
 * retransmit), for the passive side only: a peer connects to our port 7,
 * and everything it sends comes back.
 *
 *   segment header (20 bytes, then options, then data):
 *   | src port | dst port | sequence number | acknowledgment number |
 *   | offset/flags | window | checksum | urgent pointer |
 */

#define FIN 0x01
#define SYN 0x02
#define RST 0x04
#define PSH 0x08
#define ACK 0x10

#define DEFAULT_MSS 536 /* what a peer must accept if it says nothing */
#define OUR_MSS (ETH_MTU - IP_HLEN - TCP_HLEN)
#define RTO_INITIAL 1000
#define RTO_MIN 200
#define RTO_MAX 60000
#define MAX_RETRIES 8

/* Sequence numbers wrap around at 2^32, so "a before b" is decided by the
 * sign of the difference, which works as long as they are within 2^31. */
#define SEQ_LT(a, b) ((int32_t)((a) - (b)) < 0)
#define SEQ_LE(a, b) ((int32_t)((a) - (b)) <= 0)

typedef struct {
    uint16_t src_port, dst_port;
    uint32_t seq, ack;
    uint8_t flags;
    uint16_t window;
    uint16_t mss; /* from the MSS option, 0 if none */
    const uint8_t *data;
    size_t len;
} segment_t;

static uint32_t random32(netstack_t *s)
{
    uint32_t x = s->rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    s->rng = x != 0 ? x : 1;
    return x;
}

/* ---- sending ---------------------------------------------------------------- */

static void send_segment(netstack_t *s,
                         uint32_t dst,
                         uint16_t src_port,
                         uint16_t dst_port,
                         uint32_t seq,
                         uint32_t ack,
                         uint8_t flags,
                         uint16_t window,
                         const uint8_t *data,
                         size_t len,
                         bool mss_option)
{
    uint8_t seg[ETH_MTU];
    size_t hlen = TCP_HLEN + (mss_option ? 4 : 0);
    put16(seg, src_port);
    put16(seg + 2, dst_port);
    put32(seg + 4, seq);
    put32(seg + 8, ack);
    seg[12] = (uint8_t)(hlen / 4 << 4);
    seg[13] = flags;
    put16(seg + 14, window);
    put16(seg + 16, 0);
    put16(seg + 18, 0);
    if (mss_option) {
        seg[20] = 2; /* kind: MSS */
        seg[21] = 4; /* length */
        put16(seg + 22, OUR_MSS);
    }
    if (len > 0) {
        memcpy(seg + hlen, data, len); /* data may be NULL when len is 0 */
    }
    uint16_t total = (uint16_t)(hlen + len);
    put16(seg + 16, checksum(seg, total, pseudo_header_sum(s->ip, dst, PROTO_TCP, total)));
    ip_send(s, dst, PROTO_TCP, seg, total);
}

/* Our receive window: the free space in rx (at most 65535 without the
 * window scale option). */
static uint16_t window(const tcb_t *c)
{
    uint32_t free_space = TCP_BUF - c->rx_len;
    return (uint16_t)(free_space > 65535 ? 65535 : free_space);
}

static void
send_tcb(netstack_t *s, tcb_t *c, uint32_t seq, uint8_t flags, const uint8_t *data, size_t len)
{
    c->last_window = window(c);
    send_segment(s,
                 c->remote_ip,
                 c->local_port,
                 c->remote_port,
                 seq,
                 c->rcv_nxt,
                 flags,
                 (uint16_t)c->last_window,
                 data,
                 len,
                 (flags & SYN) != 0);
}

static void send_ack(netstack_t *s, tcb_t *c)
{
    send_tcb(s, c, c->snd_nxt, ACK, NULL, 0);
}

/* A reset for a segment that belongs to no connection (RFC 793, page 36). */
static void send_reset(netstack_t *s, uint32_t src, const segment_t *g)
{
    if (g->flags & RST) {
        return; /* never answer a reset with a reset */
    }
    uint32_t seg_len = (uint32_t)g->len + ((g->flags & SYN) ? 1 : 0) + ((g->flags & FIN) ? 1 : 0);
    if (g->flags & ACK) {
        send_segment(s, src, g->dst_port, g->src_port, g->ack, 0, RST, 0, NULL, 0, false);
    } else {
        send_segment(
            s, src, g->dst_port, g->src_port, 0, g->seq + seg_len, RST | ACK, 0, NULL, 0, false);
    }
    s->stats.resets_sent++;
}

static void start_timer(netstack_t *s, tcb_t *c)
{
    c->rto_deadline = s->now + c->rto;
}

static void advance(tcb_t *c, uint32_t n)
{
    c->snd_nxt += n;
    if (SEQ_LT(c->snd_max, c->snd_nxt)) {
        c->snd_max = c->snd_nxt;
    }
}

/*
 * Sends whatever the windows allow: new data up to the peer's receive
 * window, then a FIN once everything is sent and the connection is being
 * closed. Sequence space: tx holds the data from snd_una on, and the FIN,
 * once requested, takes the sequence number after the data:
 *
 *   snd_una            snd_nxt                       snd_una + tx_len
 *     | sent, unacked     | not sent yet                 | FIN
 */
static void output(netstack_t *s, tcb_t *c)
{
    if (c->state != TCP_ESTABLISHED && c->state != TCP_CLOSE_WAIT && c->state != TCP_LAST_ACK) {
        return;
    }
    uint32_t in_flight = c->snd_nxt - c->snd_una;
    bool fin_out = in_flight > c->tx_len; /* the FIN is between snd_una and snd_nxt */
    uint32_t data_sent = fin_out ? c->tx_len : in_flight;
    while (data_sent < c->tx_len) {
        uint32_t window_left = c->snd_wnd > in_flight ? c->snd_wnd - in_flight : 0;
        uint32_t n = c->tx_len - data_sent;
        n = n < c->mss ? n : c->mss;
        n = n < window_left ? n : window_left;
        if (n == 0) {
            /* The peer's window is full. If nothing is in flight, no ACK
             * will come to reopen it unless we ask: the timer will send a
             * window probe (the "persist" timer of RFC 793). */
            if (in_flight == 0 && c->rto_deadline == 0) {
                start_timer(s, c);
            }
            break;
        }
        send_tcb(s, c, c->snd_nxt, ACK | PSH, c->tx + data_sent, n);
        if (!c->timing) {
            c->timing = true; /* time this segment's round trip */
            c->rtt_seq = c->snd_nxt + n;
            c->rtt_start = s->now;
        }
        advance(c, n);
        in_flight += n;
        data_sent += n;
        if (c->rto_deadline == 0) {
            start_timer(s, c);
        }
    }
    if (c->close_requested && !fin_out && !c->fin_acked && data_sent == c->tx_len) {
        send_tcb(s, c, c->snd_nxt, FIN | ACK, NULL, 0);
        advance(c, 1);
        if (c->state == TCP_CLOSE_WAIT) {
            c->state = TCP_LAST_ACK;
        }
        if (c->rto_deadline == 0) {
            start_timer(s, c);
        }
    }
    /* The application consumed data and the window opened: tell the peer,
     * or a peer that saw a small window could wait forever. */
    if (window(c) >= c->last_window + c->mss || (c->last_window == 0 && window(c) > 0)) {
        send_ack(s, c);
    }
}

/* ---- connections --------------------------------------------------------------- */

static tcb_t *find(netstack_t *s, uint32_t ip, uint16_t remote_port, uint16_t local_port)
{
    for (int i = 0; i < MAX_CONNS; i++) {
        tcb_t *c = s->conns[i];
        if (c && c->remote_ip == ip && c->remote_port == remote_port &&
            c->local_port == local_port) {
            return c;
        }
    }
    return NULL;
}

static void release(netstack_t *s, tcb_t *c)
{
    for (int i = 0; i < MAX_CONNS; i++) {
        if (s->conns[i] == c) {
            free(c);
            s->conns[i] = NULL;
            return;
        }
    }
}

/* A SYN to the echo port: a new connection, answered with SYN-ACK. */
static void accept_syn(netstack_t *s, uint32_t src, const segment_t *g)
{
    int slot = -1;
    for (int i = 0; i < MAX_CONNS && slot < 0; i++) {
        slot = s->conns[i] == NULL ? i : -1;
    }
    tcb_t *c = slot >= 0 ? calloc(1, sizeof(tcb_t)) : NULL;
    if (c == NULL) {
        send_reset(s, src, g); /* no room: refuse */
        return;
    }
    s->conns[slot] = c;
    c->state = TCP_SYN_RCVD;
    c->remote_ip = src;
    c->remote_port = g->src_port;
    c->local_port = g->dst_port;
    c->rcv_nxt = g->seq + 1; /* a SYN takes one sequence number */
    /* A random initial sequence number, so that segments from an old
     * connection between the same ports are not taken for new ones, and
     * so that an attacker cannot guess them. */
    c->iss = random32(s);
    c->snd_una = c->iss;
    c->snd_nxt = c->iss + 1;
    c->snd_max = c->iss + 1;
    c->snd_wnd = g->window;
    c->mss = g->mss ? (g->mss < OUR_MSS ? g->mss : OUR_MSS) : DEFAULT_MSS;
    c->rto = RTO_INITIAL;
    send_tcb(s, c, c->iss, SYN | ACK, NULL, 0);
    start_timer(s, c);
    s->stats.connections++;
}

/* RFC 6298: smooth the round-trip samples, and set the timeout to the
 * smoothed time plus four times its variation. */
static void rtt_sample(tcb_t *c, int sample)
{
    if (c->srtt == 0) {
        c->srtt = sample > 0 ? sample : 1;
        c->rttvar = sample / 2;
    } else {
        int delta = c->srtt - sample;
        c->rttvar = (3 * c->rttvar + (delta < 0 ? -delta : delta)) / 4;
        c->srtt = (7 * c->srtt + sample) / 8;
    }
    c->rto = c->srtt + 4 * c->rttvar;
    c->rto = c->rto < RTO_MIN ? RTO_MIN : c->rto > RTO_MAX ? RTO_MAX : c->rto;
}

/* Go back to the oldest unacknowledged byte and send from there. */
static void retransmit(netstack_t *s, tcb_t *c)
{
    c->snd_nxt = c->snd_una;
    c->timing = false; /* Karn's rule: no samples from retransmitted data */
    s->stats.retransmissions++;
    if (c->state == TCP_SYN_RCVD) {
        c->snd_nxt = c->iss + 1;
        send_tcb(s, c, c->iss, SYN | ACK, NULL, 0);
    } else if (c->snd_wnd == 0 && c->tx_len > 0) {
        /* A window probe: one byte, which the peer must answer with its
         * current window even if it cannot take the byte. */
        send_tcb(s, c, c->snd_nxt, ACK, c->tx, 1);
        advance(c, 1);
    } else {
        output(s, c);
    }
}

/* Fast retransmit resends only the oldest unacknowledged segment, the one
 * the duplicate ACKs say is missing; the rest has probably arrived. */
static void resend_first(netstack_t *s, tcb_t *c)
{
    if (c->tx_len > 0) {
        uint32_t n = c->tx_len < c->mss ? c->tx_len : c->mss;
        send_tcb(s, c, c->snd_una, ACK | PSH, c->tx, n);
    } else if (c->close_requested && !c->fin_acked) {
        send_tcb(s, c, c->snd_una, FIN | ACK, NULL, 0);
    }
    c->timing = false;
}

static void on_ack(netstack_t *s, tcb_t *c, const segment_t *g)
{
    /* Acceptable up to the highest byte ever sent, not just snd_nxt: after
     * a timeout snd_nxt goes back, and the ACK for data sent before it may
     * still arrive. */
    if (SEQ_LT(c->snd_una, g->ack) && SEQ_LE(g->ack, c->snd_max)) {
        uint32_t acked = g->ack - c->snd_una;
        uint32_t data = acked < c->tx_len ? acked : c->tx_len;
        if (acked > c->tx_len) {
            c->fin_acked = true; /* the ACK covers the FIN after the data */
        }
        memmove(c->tx, c->tx + data, c->tx_len - data);
        c->tx_len -= data;
        c->snd_una = g->ack;
        if (SEQ_LT(c->snd_nxt, c->snd_una)) {
            c->snd_nxt = c->snd_una;
        }
        if (c->timing && SEQ_LE(c->rtt_seq, g->ack)) {
            rtt_sample(c, (int)(s->now - c->rtt_start));
            c->timing = false;
        }
        c->retries = 0;
        c->dupacks = 0;
        /* Restart the timer for what is still in flight, or stop it. */
        c->rto_deadline = c->snd_una == c->snd_max ? 0 : s->now + c->rto;
    } else if (g->ack == c->snd_una && g->len == 0 && c->snd_una != c->snd_max &&
               g->window == c->snd_wnd) {
        /* A duplicate ACK: the peer got a segment after a gap. Three in a
         * row almost certainly mean a lost segment: resend it now rather
         * than wait for the timeout (fast retransmit). */
        if (++c->dupacks == 3) {
            s->stats.fast_retransmits++;
            s->stats.retransmissions++;
            resend_first(s, c);
        }
    }
    if (SEQ_LE(c->snd_una, g->ack)) {
        c->snd_wnd = g->window;
    }
}

/* Appends data that starts exactly at rcv_nxt, as much as rx has room for;
 * a FIN after all of it means the peer has finished sending. */
static void take(tcb_t *c, const uint8_t *data, uint32_t len, bool fin)
{
    uint32_t room = TCP_BUF - c->rx_len;
    uint32_t n = len < room ? len : room;
    if (n > 0) {
        memcpy(c->rx + c->rx_len, data, n);
    }
    c->rx_len += n;
    c->rcv_nxt += n;
    if (fin && n == len && !c->fin_received) {
        c->fin_received = true;
        c->rcv_nxt++;
        if (c->state == TCP_ESTABLISHED) {
            c->state = TCP_CLOSE_WAIT;
        }
    }
}

/* Keeps a segment that arrived after a gap, if it fits in our window. */
static void queue(tcb_t *c, uint32_t seq, const uint8_t *data, uint32_t len, bool fin)
{
    if (seq - c->rcv_nxt + len > TCP_BUF - c->rx_len || len > sizeof(c->ooo[0].data)) {
        return;
    }
    ooo_segment_t *free_slot = NULL;
    for (int i = 0; i < OOO_SLOTS; i++) {
        if (c->ooo[i].used && c->ooo[i].seq == seq && c->ooo[i].len >= len) {
            return; /* have it already */
        }
        if (!c->ooo[i].used && free_slot == NULL) {
            free_slot = &c->ooo[i];
        }
    }
    if (free_slot != NULL) {
        free_slot->used = true;
        free_slot->seq = seq;
        free_slot->len = (uint16_t)len;
        free_slot->fin = fin;
        if (len > 0) {
            memcpy(free_slot->data, data, len);
        }
    }
}

/* After rcv_nxt moved: takes queued segments that now continue the data. */
static void merge_queued(tcb_t *c)
{
    bool progress = true;
    while (progress && !c->fin_received) {
        progress = false;
        for (int i = 0; i < OOO_SLOTS; i++) {
            ooo_segment_t *q = &c->ooo[i];
            if (!q->used || SEQ_LT(c->rcv_nxt, q->seq)) {
                continue; /* empty, or still after a gap */
            }
            uint32_t end = q->seq + q->len;
            if (SEQ_LT(c->rcv_nxt, end) || (q->fin && end == c->rcv_nxt)) {
                uint32_t skip = c->rcv_nxt - q->seq;
                uint32_t before = c->rcv_nxt;
                take(c, q->data + skip, q->len - skip, q->fin);
                if (c->rcv_nxt == before) {
                    continue; /* no room in rx yet */
                }
                progress = true;
                if (SEQ_LT(c->rcv_nxt, end) || (q->fin && !c->fin_received)) {
                    continue; /* partly taken: the rest waits for room */
                }
            }
            q->used = false; /* taken, or entirely old */
        }
    }
}

/*
 * Takes the segment's data. What continues the data received so far goes
 * into rx, together with queued segments it now connects to; a segment
 * after a gap is queued. Returns whether an ACK is due.
 */
static bool on_data(tcb_t *c, const segment_t *g)
{
    bool fin = (g->flags & FIN) != 0;
    if (g->len == 0 && !fin) {
        /* An empty segment needs no answer if it is where we expect, but
         * one with an old sequence number must get an ACK (RFC 793): that
         * is how a peer probes a zero window, and how it would learn that
         * the window opened if our update was lost. */
        return g->seq != c->rcv_nxt;
    }
    uint32_t seq = g->seq;
    const uint8_t *data = g->data;
    uint32_t len = (uint32_t)g->len;
    if (SEQ_LT(seq, c->rcv_nxt)) {
        uint32_t old = c->rcv_nxt - seq; /* already received */
        if (old > len || (old == len && (!fin || c->fin_received))) {
            return true; /* a duplicate: ACK it again, so the peer stops */
        }
        data += old;
        len -= old;
        seq += old;
    }
    if (seq != c->rcv_nxt) {
        queue(c, seq, data, len, fin);
        return true; /* the ACK repeats what we expect: a duplicate ACK */
    }
    take(c, data, len, fin);
    merge_queued(c);
    return true;
}

static bool parse(const uint8_t *p, size_t len, uint32_t src, uint32_t dst, segment_t *g)
{
    if (len < TCP_HLEN) {
        return false;
    }
    size_t hlen = (size_t)(p[12] >> 4) * 4;
    if (hlen < TCP_HLEN || hlen > len ||
        checksum(p, len, pseudo_header_sum(src, dst, PROTO_TCP, (uint16_t)len)) != 0) {
        return false;
    }
    memset(g, 0, sizeof(*g));
    g->src_port = get16(p);
    g->dst_port = get16(p + 2);
    g->seq = get32(p + 4);
    g->ack = get32(p + 8);
    g->flags = p[13];
    g->window = get16(p + 14);
    g->data = p + hlen;
    g->len = len - hlen;
    /* Options: kind 0 ends them, 1 is padding, the rest are kind, length, value. */
    for (size_t i = TCP_HLEN; i < hlen;) {
        uint8_t kind = p[i];
        if (kind == 0) {
            break;
        }
        if (kind == 1) {
            i++;
            continue;
        }
        if (i + 1 >= hlen || p[i + 1] < 2 || i + p[i + 1] > hlen) {
            break;
        }
        if (kind == 2 && p[i + 1] == 4) {
            g->mss = get16(p + i + 2);
        }
        i += p[i + 1];
    }
    return true;
}

void tcp_input(netstack_t *s, uint32_t src, uint32_t dst, const uint8_t *p, size_t len)
{
    segment_t g;
    if (!parse(p, len, src, dst, &g)) {
        s->stats.dropped++;
        return;
    }
    tcb_t *c = find(s, src, g.src_port, g.dst_port);
    if (c == NULL) {
        if ((g.flags & (SYN | ACK | RST)) == SYN && g.dst_port == ECHO_PORT) {
            accept_syn(s, src, &g);
        } else {
            send_reset(s, src, &g); /* nothing listens here, or a stray segment */
        }
        return;
    }
    if (g.flags & RST) {
        /* Believe a reset only if it is in our window, or anyone could
         * close our connections by guessing the ports. */
        if (SEQ_LE(c->rcv_nxt, g.seq) && SEQ_LT(g.seq, c->rcv_nxt + window(c) + 1)) {
            release(s, c);
        }
        return;
    }
    if (c->state == TCP_SYN_RCVD) {
        if (g.flags & SYN) {
            send_tcb(s, c, c->iss, SYN | ACK, NULL, 0); /* our SYN-ACK was lost */
            return;
        }
        if (!(g.flags & ACK) || g.ack != c->iss + 1) {
            return;
        }
        c->state = TCP_ESTABLISHED; /* the handshake is complete */
        c->snd_una = g.ack;
        c->snd_wnd = g.window;
        c->rto_deadline = 0;
        c->retries = 0;
    } else if (g.flags & SYN) {
        send_ack(s, c); /* a stray SYN: our ACK tells the peer where we are */
        return;
    }
    if (g.flags & ACK) {
        on_ack(s, c, &g);
    }
    if (c->state == TCP_LAST_ACK && c->fin_acked) {
        release(s, c); /* our FIN is acknowledged: the connection is over */
        return;
    }
    if (on_data(c, &g)) {
        send_ack(s, c);
    }
}

/* The echo service: what arrived goes back out, and when the peer
 * finishes, so do we. */
static void echo(netstack_t *s, tcb_t *c)
{
    uint32_t n = c->rx_len < TCP_BUF - c->tx_len ? c->rx_len : TCP_BUF - c->tx_len;
    memcpy(c->tx + c->tx_len, c->rx, n);
    c->tx_len += n;
    memmove(c->rx, c->rx + n, c->rx_len - n);
    c->rx_len -= n;
    s->stats.bytes_echoed += n;
    if (c->fin_received && c->rx_len == 0) {
        c->close_requested = true;
    }
}

void tcp_poll(netstack_t *s)
{
    for (int i = 0; i < MAX_CONNS; i++) {
        tcb_t *c = s->conns[i];
        if (c == NULL) {
            continue;
        }
        if (c->rto_deadline != 0 && s->now >= c->rto_deadline) {
            if (++c->retries > MAX_RETRIES) {
                send_tcb(s, c, c->snd_nxt, RST, NULL, 0); /* the peer is gone */
                release(s, c);
                continue;
            }
            c->rto = c->rto * 2 < RTO_MAX ? c->rto * 2 : RTO_MAX; /* back off */
            retransmit(s, c);
            start_timer(s, c);
        }
        if (c->state == TCP_ESTABLISHED || c->state == TCP_CLOSE_WAIT) {
            echo(s, c);
        }
        output(s, c);
    }
}
