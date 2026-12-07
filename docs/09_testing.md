# Chapter 09: Testing

```bash
make test               # the stack, driven with hand-built frames: no root needed
make integration-test   # ustack on a TAP device against the Linux kernel (uses sudo)
make sanitize           # both under ASan and UBSan
make valgrind           # both under valgrind
```

## Hand-built frames

`tests/test_stack.c` plays the other host. It builds Ethernet frames byte by byte, gives them to `stack_input`, and checks every frame the stack hands to its output function, checksums included. Because the stack takes the time as an argument, the test also controls the clock: it can step to 999 ms after a segment was sent and check that nothing was retransmitted, then to 1001 ms and check that it was.

```c
static void test_tcp_echo_and_close(void)
{
    uint32_t iss = connect_from(40000, 1000);
    send_tcp(40000, 7, 1001, iss + 1, F_ACK | F_PSH, "hello", false);
    CHECK(g_nout == 2);
    out_seg_t ack = out_tcp(0);
    out_seg_t data = out_tcp(1);
    CHECK(ack.flags == F_ACK && ack.ack == 1006 && ack.len == 0);
    CHECK(data.seq == iss + 1 && data.len == 5 && memcmp(data.data, "hello", 5) == 0);
    send_tcp(40000, 7, 1006, iss + 6, F_ACK, NULL, false);
    CHECK(g_nout == 0);

    /* The peer closes: we acknowledge its FIN, and close too. */
    send_tcp(40000, 7, 1006, iss + 6, F_FIN | F_ACK, NULL, false);
    CHECK(g_nout == 2);
    CHECK(out_tcp(0).flags == F_ACK && out_tcp(0).ack == 1007);
    CHECK(out_tcp(1).flags == (F_FIN | F_ACK) && out_tcp(1).seq == iss + 6);
    send_tcp(40000, 7, 1007, iss + 7, F_ACK, NULL, false);
    for (int i = 0; i < MAX_CONNS; i++) {
        CHECK(g_s.conns[i] == NULL); /* the connection is gone */
    }
}
```

Its cases: the RFC 1071 checksum example; an ARP request for us (answered) and for someone else (ignored); ping with an odd-length payload; an IP header with a bad checksum (dropped); UDP echo, with and without a checksum; a full TCP connection, from SYN to the last ACK; a SYN to a closed port (reset) and a reset in the window (connection closed); a segment after a gap (queued, then delivered with the gap); a zero-window probe (answered); the retransmission timer; and three duplicate ACKs (fast retransmit).

## The kernel as the peer

`tests/integration.py` starts `ustack`, gives the kernel's side of the TAP device its address with the same `ioctl` calls `ip addr add` and `ip link set up` make, and then uses ordinary sockets: a raw ICMP socket for ping, UDP, and TCP connections whose data is checked with SHA-256. The tests need root to create the device; the Makefile runs them with `sudo`, and the Docker job passes the container `/dev/net/tun` and the `NET_ADMIN` capability.

Then it starts `ustack` again with `-l 10`, which drops 10% of frames in each direction at random, and sends 128 KiB through it.

## What the loss test found

The loss test was the most useful test in this repository. It found three bugs that the unit tests, written alongside the code, had not:

1. ACKs were accepted only up to `snd_nxt`, which moves back on a timeout, so the ACK for data sent before the timeout was thrown away ([chapter 7](./07_retransmission.md)).
2. Empty segments with an old sequence number got no ACK, so Linux's zero-window probes went unanswered ([chapter 5](./05_sending_and_windows.md)).
3. Segments after a gap were dropped, which is allowed, but made recovery so slow without SACK that the same 128 KiB took from about 3 to over 200 seconds in different runs ([chapter 6](./06_receiving_in_order.md)).

With the fixes, the same transfer took between 0.2 and 3.6 seconds across the CI jobs of one round, and between 0.3 and 17.5 seconds in the next: the losses fall at random, and an unlucky run waits through timeouts that double each time. Before them, runs took up to 203 seconds or never finished. The second and third fixes also gained unit tests that reproduce the situation with hand-built frames, so they no longer depend on luck to be found; the first needs a window that limits a retransmission, which only the loss test produces so far.

## Where to go from here

- **Congestion control** (RFC 5681): slow start and congestion avoidance, so that the stack can be let loose on a real network.
- **Selective acknowledgments** (RFC 2018) and **window scaling** (RFC 7323): the options Linux offered and `ustack` declined.
- **Active open**: `connect` from `ustack` to a server, which adds the `SYN_SENT`, `FIN_WAIT`, and `TIME_WAIT` states.
- **A socket API**: listen, accept, read, and write for applications other than echo.
- **IP fragmentation and reassembly**, **IPv6**, and **routing** through a gateway.
