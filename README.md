# TCP/IP Stack in C

`ustack`, a TCP/IP stack built from scratch that runs in user space on a Linux TAP device. It answers ARP, replies to ping, and echoes UDP datagrams and TCP connections on port 7, interoperating with the Linux kernel's own stack: the TCP handshake with the MSS option, flow control with receive windows and window probes, retransmission with RFC 6298 timing and fast retransmit, a queue for out-of-order segments, both directions of FIN, and resets. It is an educational implementation, not meant for production use.

```text
$ sudo ./ustack ustap0 192.168.77.2 &
$ sudo ip addr add 192.168.77.1/24 dev ustap0 && sudo ip link set ustap0 up
$ ping -c 1 192.168.77.2
$ echo hello | nc -q 1 192.168.77.2 7
hello
```

## Architecture Overview

```text
   Linux kernel (192.168.77.1)
          |  tap0: Ethernet frames
          v
+----------------------------------------------------------------+
| main.c: read/write the TAP fd, 10 ms timer, optional frame loss |
+----------------------------------------------------------------+
          | stack_input(frame, now)        ^ output(frame)
          v                                |
+----------------------------------------------------------------+
| stack.c   Ethernet --> ARP: answer, learn                      |
|                    --> IPv4: check, dispatch --> ICMP echo     |
|                                            --> UDP echo :7     |
|                                            --> tcp.c           |
| tcp.c     connections (TCBs): handshake, ACKs, windows,        |
|           out-of-order queue, retransmission, FIN, RST; echo   |
+----------------------------------------------------------------+
```

- **`src/net.c`**: the Internet checksum and the TCP/UDP pseudo-header.
- **`src/stack.c`**: Ethernet frames, ARP (replies and a 16-entry cache), IPv4 input checks and output, ICMP echo replies, UDP echo.
- **`src/tcp.c`**: TCP for the passive side: up to 64 connections, each with 64 KiB send and receive buffers.
- **`src/tap.c`**, **`src/main.c`**: the TAP device and the `ustack` program.

## Memory Layout

```text
netstack_t
+-------------------------------------------+
| ip, mac, now, output function             |
| arp[16]: { ip, mac }                      |
| conns[64] -> tcb_t (heap, one per connection, about 180 KB)
| stats                                     |
+-------------------------------------------+

tcb_t
+-------------------------------------------------------------+
| state, remote ip and port, local port                       |
| iss, snd_una, snd_nxt, snd_max, snd_wnd, mss                |
| tx[65536]: | sent, unacked | not yet sent |    (from snd_una)
| rcv_nxt, last_window                                        |
| rx[65536]: | received in order, not yet consumed |          |
| ooo[32]: { seq, len, fin, data[1500] }  after a gap         |
| rto, srtt, rttvar, rto_deadline, retries, dupacks           |
+-------------------------------------------------------------+

a TCP segment in an Ethernet frame:
| dst MAC | src MAC | 0x0800 | IPv4 header (20) | TCP header (20, +4 MSS) | data |
```

## How it Works

1. **Ethernet**: frames for our MAC address (or broadcast) go to ARP or IPv4; everything else is ignored.
2. **ARP**: requests for our address are answered, and the asker's address is remembered for replies.
3. **IPv4**: the header is checked (length, checksum, our address, no fragments), then ICMP, UDP, or TCP takes the payload.
4. **TCP**: a SYN to port 7 creates a connection with a random initial sequence number; data in order goes to the receive buffer, data after a gap to a queue; every data segment is acknowledged.
5. **Echo and output**: received bytes move to the send buffer, which is sent within the peer's window; a FIN follows once the peer has closed and everything is sent.
6. **Timers**: unacknowledged data is resent after the RTO (doubling each time), or at once after three duplicate ACKs.

## Building and Testing

Linux. Requires a C11 compiler, `make`, and Python 3; the integration tests need root (for the TAP device) and use `sudo`.

```bash
make build                 # ./ustack
make test                  # the stack driven with hand-built frames (no root)
make integration-test      # ustack on a TAP device against the kernel, with and without loss
make check                 # format-check, cppcheck, docs-check, unit and integration tests
make sanitize              # everything under ASan and UBSan
make valgrind              # everything under valgrind
make docker-check          # check and sanitize in the Dockerfile's image (given /dev/net/tun)
```

Formatting uses clang-format 18.1.8 (`pipx install clang-format==18.1.8`), the version CI pins.

## Documentation

The guide in [docs/](docs/README.md) explains the code chapter by chapter:

1. [A Network Stack in User Space](docs/01_a_network_stack_in_user_space.md)
2. [Ethernet and ARP](docs/02_ethernet_and_arp.md)
3. [IPv4, ICMP, and UDP](docs/03_ipv4_and_checksums.md)
4. [TCP Segments and the Handshake](docs/04_tcp_segments_and_the_handshake.md)
5. [Sending and Windows](docs/05_sending_and_windows.md)
6. [Receiving in Order](docs/06_receiving_in_order.md)
7. [Retransmission](docs/07_retransmission.md)
8. [Closing](docs/08_closing.md)
9. [Testing](docs/09_testing.md)

## Limitations

The passive side of TCP only (no `connect`), one echo service, no congestion control, no SACK, window scaling, or timestamps, no delayed ACKs, no IP fragments, no IPv6, no routing (hosts on the same network only), and ARP entries never expire.

## License

MIT. See [LICENSE](LICENSE).
