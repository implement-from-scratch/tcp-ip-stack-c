# Chapter 08: Closing

A TCP connection is two streams, one in each direction, and each side closes its own sending direction with a FIN. The other direction stays open until its sender closes it too. The echo service uses exactly that: the client sends its data and then a FIN (`shutdown(SHUT_WR)` in the test), keeps reading the echo, and `ustack` closes its side once everything has been echoed.

```text
client (kernel)                        ustack
   FIN, seq = m        ------->                     ESTABLISHED -> CLOSE_WAIT
                       <-------   ACK, ack = m + 1
                                  (echo the rest of the data)
                       <-------   FIN, seq = n                  -> LAST_ACK
   ACK, ack = n + 1    ------->                     the connection is released
```

## The peer's FIN

A FIN, like a SYN, takes one sequence number, so it is acknowledged with `m + 1`. It counts only when it arrives in order, after all the data before it; a FIN after a gap waits in the queue of [chapter 6](./06_receiving_in_order.md) like data. When `take` accepts it, the connection moves to `CLOSE_WAIT`: the peer is finished, and it is this side's turn.

## Our FIN

The echo service asks to close once the peer has finished and everything received has been passed on:

```c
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
```

`output` sends the FIN after the last byte of data, and moves to `LAST_ACK`. The FIN may be lost like anything else, so it is in the sequence space and the timer covers it: a retransmission resends it after the data. When the ACK that covers it arrives, `on_ack` notes it:

```c
        if (acked > c->tx_len) {
            c->fin_acked = true; /* the ACK covers the FIN after the data */
```

and the connection is released:

```c
    if (c->state == TCP_LAST_ACK && c->fin_acked) {
        release(s, c); /* our FIN is acknowledged: the connection is over */
        return;
```

## TIME_WAIT

The side that closes *first* has one more duty, which `ustack` never has because it always closes second. After acknowledging the other side's FIN, it waits in `TIME_WAIT` for twice the maximum segment lifetime (Linux uses 60 seconds) before forgetting the connection. Two reasons: if its final ACK is lost, the other side resends its FIN, and that must be answered with an ACK rather than a reset; and old segments of the connection, still wandering the network, must die out before a new connection with the same four numbers can be confused by them. Busy servers that close connections first can accumulate thousands of connections in `TIME_WAIT`, which is one reason servers prefer their clients to close first.

## Abortive close

A reset ends a connection at once, in both directions, with no handshake and without delivering data still in flight. `ustack` sends one when a connection's retransmissions have failed eight times, and accepts one from the peer when its sequence number is in the window.
