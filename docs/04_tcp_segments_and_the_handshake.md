# Chapter 04: TCP Segments and the Handshake

IP delivers packets, but some get lost, some arrive twice, and some arrive in a different order than they were sent. TCP (RFC 793) builds a reliable, ordered stream of bytes on top. Its central idea is the *sequence number*: every byte sent in a connection has a number, and the receiver says how far it has received everything with an *acknowledgment* (ACK) number.

## The segment

```c
 * TCP (RFC 793, with RFC 6298 retransmission timing and RFC 5681 fast
 * retransmit), for the passive side only: a peer connects to our port 7,
 * and everything it sends comes back.
 *
 *   segment header (20 bytes, then options, then data):
 *   | src port | dst port | sequence number | acknowledgment number |
 *   | offset/flags | window | checksum | urgent pointer |
 */
```

`parse` checks the segment against the pseudo-header checksum and reads its fields:

```c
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
```

The header can be followed by options. Linux offers four in its first segment: the maximum segment size (MSS), selective acknowledgments, timestamps, and window scaling. `ustack` reads only the MSS, the largest segment the peer accepts, and offers only its own. An option the receiver does not offer back is not used, so Linux runs the connection without the other three. Unknown options are skipped by their length field, which is checked so that a crafted option cannot make the parser read past the header.

Sequence numbers are 32 bits and wrap around, so "a comes before b" cannot be `a < b`. It is decided by the sign of the difference, which is right as long as the two are within 2^31 of each other, far more than any window:

```c
#define SEQ_LT(a, b) ((int32_t)((a) - (b)) < 0)
#define SEQ_LE(a, b) ((int32_t)((a) - (b)) <= 0)
```

## The three-way handshake

```text
client (kernel)                         ustack
    SYN, seq = x            ------->
                            <-------    SYN+ACK, seq = y, ack = x + 1
    ACK, ack = y + 1        ------->
```

A SYN counts as one byte of sequence space, so it is acknowledged with `x + 1`. Each side picks its own initial sequence number; ustack's is random:

```c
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
```

A random initial sequence number does two jobs. Segments from an earlier connection between the same two ports, delayed in the network, fall outside the new connection's sequence space and are ignored. And an attacker who cannot see the traffic cannot guess the numbers, so cannot inject data or reset the connection by forging segments. Early TCP implementations used a predictable counter, and attacks on that were among the first famous network attacks.

The connection waits in `SYN_RCVD` until the third segment acknowledges its SYN. If the SYN-ACK is lost, the client sends its SYN again, and ustack repeats the SYN-ACK; ustack's own timer also resends it.

## Connections are found by four numbers

A connection is identified by the remote address, remote port, local address, and local port. Twenty connections from the same client differ only in the client's port, which is how the test's twenty simultaneous transfers are kept apart:

```c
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
```

## Resets

A segment for a connection that does not exist gets a reset (RST), as RFC 793 prescribes. Its sequence number is chosen so that the receiver accepts it: the segment's ACK number if it had one, otherwise 0 with an ACK of everything the segment occupied. A connection to a port where nothing listens is refused this way, which is what `connect` reports as "connection refused":

```c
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
```

A reset is never answered with a reset, or two hosts could exchange them forever. An incoming reset closes a connection only if its sequence number falls in the receive window. Otherwise anyone who knew the four numbers of a connection could close it with one forged packet; RFC 5961 tightens this further, to an exact match.
