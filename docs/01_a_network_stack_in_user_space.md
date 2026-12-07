# Chapter 01: A Network Stack in User Space

When a program calls `connect` and `send`, the kernel's network stack does the work: it finds the other host's hardware address, wraps the data in TCP segments, IP packets, and Ethernet frames, retransmits what is lost, and hands frames to the network card. This guide builds that stack, `ustack`, as an ordinary program.

## The layers

Each layer wraps the one above it, and each solves one problem:

```text
+--------------------------------------------------+
| application: echo                                |  what the bytes mean
+--------------------------------------------------+
| TCP: a reliable, ordered byte stream             |  ports, sequence numbers, ACKs,
|      UDP: single datagrams, no promises          |  windows, retransmission
+--------------------------------------------------+
| IPv4: packets from one address to another        |  addresses, checksums
|      ICMP: control messages, such as ping        |
+--------------------------------------------------+
| Ethernet: frames between neighbors on one wire   |  hardware (MAC) addresses
|      ARP: which MAC address has this IP address? |
+--------------------------------------------------+
```

`ustack` implements all of it for one address: it answers ARP, replies to ping, and echoes UDP datagrams and TCP connections on port 7. A test in CI drives it with ordinary sockets:

```text
ok:   ping: 5 echo replies
ok:   UDP echo
ok:   TCP echo of a short message, then both sides close
ok:   TCP echo of 1 MiB arrives intact (0.01 s)
ok:   20 connections at once, 64 KiB each
ok:   a connection to a closed port is refused (RST)
```

## A TAP device

A program cannot simply take over the machine's network card. Linux offers a virtual one instead: a *TAP* device, a network interface whose wire is a file descriptor. Frames the kernel sends out of the interface can be read from the descriptor, and frames written to the descriptor arrive at the kernel as if from a cable:

```c
/*
 * A TAP device is a virtual Ethernet interface whose "wire" is a file
 * descriptor: every frame the kernel sends out of the interface can be
 * read from it, and every frame written to it arrives at the kernel as if
 * from a network card. The user-space stack is the other host on that
 * wire.
 *
 *   kernel (10.0.0.1)  <== tap0 ==>  read()/write()  <==>  ustack (10.0.0.2)
 */
```

```c
int tap_open(const char *name)
{
    int fd = open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    /* IFF_TAP: Ethernet frames (IFF_TUN would give IP packets).
     * IFF_NO_PI: no extra 4-byte header in front of each frame. */
    ifr.ifr_flags = IFF_TAP | IFF_NO_PI;
    snprintf(ifr.ifr_name, IFNAMSIZ, "%s", name);
    if (ioctl(fd, TUNSETIFF, &ifr) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}
```

The test gives the kernel's side of the device the address 192.168.77.1 and starts `ustack` as 192.168.77.2. To the kernel, `ustack` is just another host on a small Ethernet network, and the kernel's own TCP implementation is the peer that `ustack` must interoperate with. That is the strictest test available: Linux's TCP is one of the most widely used implementations in the world, and it does not make allowances.

## A pure core

Like the Raft guide in this series, the protocol code does no I/O:

```c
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
```

`stack_input` takes a frame, `stack_tick` takes the time, and frames to send go to an output function. `src/main.c` connects that to the TAP device and a 10 ms timer. The unit tests connect it to an array instead, and play the other host with frames they build byte by byte, so every protocol rule can be tested without root, without a device, and without waiting for real timeouts.

## The code

| File | What it does |
|------|--------------|
| `src/net.c`, `include/net.h` | Byte order helpers and the Internet checksum |
| `src/stack.c` | Ethernet, ARP, IPv4, ICMP echo, UDP echo |
| `src/tcp.c` | TCP: connections, sending, receiving, retransmission, closing |
| `src/tap.c` | Opening the TAP device |
| `src/main.c` | The `ustack` program, with optional packet loss for tests |
