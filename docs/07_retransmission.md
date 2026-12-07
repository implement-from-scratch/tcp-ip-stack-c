# Chapter 07: Retransmission

A sender cannot see whether a segment arrived; it can only notice that no ACK came for it. TCP has two ways of noticing: a timer, and duplicate ACKs.

## The retransmission timer

When data is in flight and no ACK arrives within the *retransmission timeout* (RTO), the sender assumes it was lost and sends it again. The timeout must be longer than a round trip, or the sender resends data that was merely slow, and not much longer, or a loss costs a long pause. Round-trip times range from microseconds (this test's TAP device) to seconds (a satellite link), so TCP measures them.

RFC 6298 specifies how. Each measured round trip `R` updates a smoothed average and a measure of its variation, and the timeout allows for four times the variation above the average:

```c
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
```

Before the first measurement the timeout is one second. Linux, like `ustack`, never goes below 200 ms, which is less than RFC 6298's minimum of one second but long enough for any delayed ACK.

Two rules keep the measurements honest. A segment that was retransmitted is not measured: when its ACK arrives, nobody knows whether it acknowledges the first transmission or the second (*Karn's algorithm*). And each timeout doubles the RTO (*exponential backoff*), because if the network is overloaded, sending more often makes it worse:

```c
        if (c->rto_deadline != 0 && s->now >= c->rto_deadline) {
            if (++c->retries > MAX_RETRIES) {
                send_tcb(s, c, c->snd_nxt, RST, NULL, 0); /* the peer is gone */
                release(s, c);
                continue;
            }
            c->rto = c->rto * 2 < RTO_MAX ? c->rto * 2 : RTO_MAX; /* back off */
            retransmit(s, c);
            start_timer(s, c);
```

After eight timeouts without any progress, the peer is presumed gone, and the connection is reset.

## Going back

On a timeout, `ustack` goes back to the oldest unacknowledged byte and sends everything from there again ("go back N"):

```c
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
```

Going back creates a subtlety, and `ustack`'s first version got it wrong. After `snd_nxt` moves back, an ACK may still arrive for data sent *before* the timeout: the segments did arrive, only their ACK was slow or lost. That ACK is above the new `snd_nxt`. The first version checked ACKs against `snd_nxt`, judged such an ACK impossible, and ignored it, while it went on resending data the peer already had. Real stacks keep the highest sequence number ever sent, `snd_max` (BSD's name), and accept any ACK up to it:

```c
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
```

## Fast retransmit

A timeout is slow to detect a loss: at least 200 ms, and usually the RTO is longer. Duplicate ACKs say more, and sooner. When a segment is lost and the ones after it arrive, each produces an ACK of the same `rcv_nxt`. One duplicate could be reordering; three in a row almost certainly mean the segment at `snd_una` is gone. RFC 5681's *fast retransmit* resends it at once:

```c
    } else if (g->ack == c->snd_una && g->len == 0 && c->snd_una != c->snd_max &&
               g->window == c->snd_wnd) {
        /* A duplicate ACK: the peer got a segment after a gap. Three in a
         * row almost certainly mean a lost segment: resend it now rather
         * than wait for the timeout (fast retransmit). */
        if (++c->dupacks == 3) {
            s->stats.fast_retransmits++;
            s->stats.retransmissions++;
            resend_first(s, c);
```

```c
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
```

Only the missing segment is resent: the duplicate ACKs prove the later ones arrived. The integration test's run with 10% loss shows both mechanisms; from its counters in CI:

```text
ok:   with 10% of frames lost each way, 128 KiB still arrive intact (3.6 s)
---- ustack -l 10, counters ----
frames in 194, out 323, dropped 51
arp replies 1, pings 0, udp echoes 0
tcp connections 1, bytes echoed 131072, retransmissions 7 (fast 4), resets 0
```

Of the seven retransmissions, four were fast; the other three were recovered by the timer, which is what happens when too few segments follow a lost one to produce three duplicate ACKs.
