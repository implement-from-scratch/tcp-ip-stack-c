# Chapter 06: Receiving in Order

The receiver's job is to hand the application the bytes in order, each exactly once, whatever the network did to the segments: lost them, repeated them, reordered them, or split them differently than they were sent.

## One number

All of it rests on `rcv_nxt`, the next byte the receiver expects. A segment is placed by comparing its sequence number with it:

- **Before `rcv_nxt`, entirely**: a duplicate, perhaps a retransmission of something whose ACK was lost. Drop it, and acknowledge again so the sender stops resending.
- **Starting before `rcv_nxt`, ending after**: partly new. Skip the old bytes, keep the rest.
- **At `rcv_nxt`**: the next bytes. Keep them.
- **After `rcv_nxt`**: something in between is missing. Keep the segment aside, and acknowledge `rcv_nxt` again.

```c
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
```

Every segment that carries data gets an ACK at once. Real stacks *delay* ACKs, waiting up to 40 ms (Linux) to acknowledge two segments at once or to piggyback the ACK on data going the other way; it halves the number of pure ACKs. `ustack` keeps it simple.

## The bytes the application can have

Bytes that continue the stream go into the receive buffer, as many as fit. A FIN after them means the peer will send nothing more:

```c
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
```

## Segments after a gap

When a segment is lost, the ones after it still arrive. A receiver may simply drop them, since the sender will retransmit; RFC 793 allows it, and the first version of `ustack` did it. It worked, but under the integration test's 10% loss, a 128 KiB transfer took anywhere from 3 to over 200 seconds in different CI runs.

The reason is in how the sender recovers. Every segment after the gap produces a duplicate ACK of `rcv_nxt`, and the sender resends the missing segment. If the receiver dropped everything after the gap, the ACK for the retransmission moves only one segment forward, and the sender learns of the next missing segment only one round trip later. Each of those retransmissions can itself be lost, and a lost retransmission costs a timeout, which doubles each time. Linux's TCP normally avoids all this with *selective acknowledgments* (SACK, RFC 2018), which tell the sender exactly which ranges arrived; `ustack` does not offer SACK, so the burden falls on the receiver.

So `ustack` keeps up to 32 segments that arrive after a gap:

```c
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
```

When the missing segment arrives, the queued segments that now continue the stream are taken in, and the ACK jumps over all of them at once:

```c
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
```

The unit test sends `later` 10 bytes ahead of the stream, then the 10 missing bytes, and checks that the reply acknowledges all 15 and echoes `0123456789later`.

The queue holds only segments that fit in the advertised window, so a sender cannot use it to make the receiver hold more than it offered. Duplicates of a queued segment are not stored twice. A segment overlapping one already queued is stored anyway; whichever is taken first moves `rcv_nxt`, and the other is then partly or wholly old, which `merge_queued` handles like any old data.
