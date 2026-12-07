# Chapter 05: Sending and Windows

## The sending side's sequence space

Everything the sender needs is a handful of sequence numbers and a buffer:

```c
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
```

```text
         snd_una                 snd_nxt            snd_una + tx_len
  acked     |  sent, not acked      |  not sent yet        |
------------+-----------------------+----------------------+
            |<---------------- tx --------------------->|
            |<------- the peer's window (snd_wnd) -------------->|
```

`tx` holds the bytes from the oldest unacknowledged one on. When an ACK arrives, the acknowledged bytes are removed from its front, and `snd_una` moves up.

## How much may be sent

The receiver says how much more it can take with the *window* field of every segment: "I have room for `snd_wnd` bytes after the ones I acknowledged". The sender may have at most that much in flight. That is *flow control*: a slow receiver throttles a fast sender instead of drowning in data.

```c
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
```

Each segment carries at most the peer's MSS, at most what the window still allows, and at most what is waiting. The FIN that closes the connection takes the sequence number after the last byte of data, and is sent only once all the data has been.

## The receive window

`ustack` advertises the free space in its receive buffer:

```c
static uint16_t window(const tcb_t *c)
{
    uint32_t free_space = TCP_BUF - c->rx_len;
    return (uint16_t)(free_space > 65535 ? 65535 : free_space);
}
```

The window field is 16 bits, so without the window scale option (RFC 7323), which ustack does not offer, a window is at most 65,535 bytes. Over a fast network with a long round trip that is the limit on a single connection's speed: one window per round trip. Window scaling multiplies the field by a power of two agreed in the handshake.

## When the window closes

If the application stops reading, the receive buffer fills and the window drops to zero, and the sender must stop. That creates a classic deadlock risk. When the application reads again, the receiver announces the new window with an ACK; if that one ACK is lost, the sender waits for a window that the receiver believes it has announced, forever.

TCP breaks the deadlock from both sides. The receiver announces a window that has opened by at least a segment's worth:

```c
    /* The application consumed data and the window opened: tell the peer,
     * or a peer that saw a small window could wait forever. */
    if (window(c) >= c->last_window + c->mss || (c->last_window == 0 && window(c) > 0)) {
        send_ack(s, c);
```

And the sender, faced with a zero window and nothing in flight, starts its *persist* timer and sends a *window probe* when it expires: a segment the receiver must answer with an ACK carrying its current window.

The receiver's half of that contract matters as much. Linux probes a zero window with an empty segment whose sequence number is one below what the receiver expects, and the receiver must answer it. RFC 793 says so: an unacceptable segment gets an ACK. An early version of `ustack` sent ACKs only for segments that carried data, so it never answered the probes: once a window update was lost, nothing could reopen the window. Before this fix, the transfer under 10% loss timed out in CI's Docker job after 120 seconds without a byte; with it, the transfer completed in every job. Now the empty segment with an old sequence number is answered:

```c
    if (g->len == 0 && !fin) {
        /* An empty segment needs no answer if it is where we expect, but
         * one with an old sequence number must get an ACK (RFC 793): that
         * is how a peer probes a zero window, and how it would learn that
         * the window opened if our update was lost. */
        return g->seq != c->rcv_nxt;
```

The unit test sends such a probe and checks for the ACK.

## What is left out: congestion control

The window protects the receiver. Nothing in `ustack` protects the network: it sends as much as the receiver allows, as fast as it can. Real TCP also keeps a *congestion window* (RFC 5681), which starts small, grows as ACKs return, and shrinks sharply when a loss suggests that a router's queue overflowed. It was added to TCP in 1988 after the Internet suffered "congestion collapse", with links busy carrying retransmissions of data that would be dropped again. On a TAP device to the local kernel there is no network to protect, but a stack that talks to the Internet must implement it.
