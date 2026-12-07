# tcp-ip-stack-c Documentation

This guide builds `ustack`, a TCP/IP stack that runs as an ordinary program on a Linux TAP device and talks to the kernel's own network stack: Ethernet and ARP, IPv4 and its checksum, ICMP echo, UDP, and TCP with the handshake, windows, retransmission (timer and fast retransmit), out-of-order segments, and closing. Read the chapters in order; each one explains one part of the code and names the file it lives in.

## Part 1: Below TCP

1. [A Network Stack in User Space](./01_a_network_stack_in_user_space.md): the layers, TAP devices, and a stack without I/O (`src/tap.c`, `include/stack.h`).
2. [Ethernet and ARP](./02_ethernet_and_arp.md): frames, MAC addresses, and finding them (`src/stack.c`).
3. [IPv4, ICMP, and UDP](./03_ipv4_and_checksums.md): headers, the Internet checksum, ping, and datagrams (`src/stack.c`, `src/net.c`).

## Part 2: TCP

4. [TCP Segments and the Handshake](./04_tcp_segments_and_the_handshake.md): sequence numbers, options, initial sequence numbers, resets (`src/tcp.c`).
5. [Sending and Windows](./05_sending_and_windows.md): the send buffer, flow control, zero windows and probes (`src/tcp.c`).
6. [Receiving in Order](./06_receiving_in_order.md): duplicates, gaps, and the out-of-order queue (`src/tcp.c`).
7. [Retransmission](./07_retransmission.md): RTT estimation, backoff, going back, and fast retransmit (`src/tcp.c`).
8. [Closing](./08_closing.md): FIN in each direction, CLOSE_WAIT and LAST_ACK, TIME_WAIT (`src/tcp.c`).

## Part 3: Proving It Works

9. [Testing](./09_testing.md): hand-built frames, the kernel as the peer, and what packet loss revealed (`tests/`).
