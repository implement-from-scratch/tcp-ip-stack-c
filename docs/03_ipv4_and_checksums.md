# Chapter 03: IPv4, ICMP, and UDP

## The IPv4 header

Every IP packet starts with a 20-byte header (more with options, which `ustack` accepts and skips): version and header length, total length, an identification and fragment field, time to live, the protocol of the payload, a checksum, and the source and destination addresses. `ip_input` checks it before believing any of it:

```c
static void ip_input(netstack_t *s, const uint8_t *p, size_t len)
{
    if (len < IP_HLEN || p[0] >> 4 != 4) {
        return;
    }
    size_t hlen = (size_t)(p[0] & 0xf) * 4;
    size_t total = get16(p + 2);
    if (hlen < IP_HLEN || total < hlen || total > len || checksum(p, hlen, 0) != 0) {
        s->stats.dropped++;
        return; /* malformed, or damaged in transit */
    }
    /* Ethernet pads short frames to 60 bytes; the IP length is the truth. */
    uint32_t src = get32(p + 12);
    uint32_t dst = get32(p + 16);
    if (dst != s->ip) {
        return;
    }
    if ((get16(p + 6) & 0x3fff) != 0) {
        s->stats.dropped++;
        return; /* a fragment: reassembly is not supported */
    }
    const uint8_t *payload = p + hlen;
    size_t plen = total - hlen;
    switch (p[9]) {
        case PROTO_ICMP:
            icmp_input(s, src, payload, plen);
            break;
        case PROTO_UDP:
            udp_input(s, src, dst, payload, plen);
            break;
        case PROTO_TCP:
            tcp_input(s, src, dst, payload, plen);
            break;
        default:
            break;
    }
}
```

The checks are the parser's defense: a header length shorter than 20 bytes, a total length past the end of the frame, or a bad checksum means a damaged or crafted packet, and it is dropped. The total length matters for another reason: Ethernet pads frames to at least 60 bytes, so a small packet arrives with trailing zeros that are not part of it.

Fragments are dropped. A packet larger than a link's MTU can be split into fragments that the receiver reassembles; `ustack` sends with the "don't fragment" bit set and never needs reassembly, because TCP sizes its segments to fit and the tests' UDP datagrams are small.

## The Internet checksum

IP, ICMP, UDP, and TCP all use the same checksum (RFC 1071): add up the data as 16-bit words in *ones' complement* arithmetic, where a carry out of the top wraps around to the bottom, and send the complement of the sum:

```c
uint16_t checksum(const uint8_t *data, size_t len, uint32_t initial)
{
    uint32_t sum = sum_words(data, len, initial);
    /* Ones' complement addition: carries out of the top wrap around. */
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (uint16_t)~sum;
}
```

The receiver sums the data *including* the checksum field. Data that arrived intact sums to all ones, whose complement is 0, so "the checksum of the whole thing is 0" is the check. The unit test uses the example from RFC 1071, whose sum is 0xddf2.

The checksum is weak: it cannot see two 16-bit words swapped, for instance. Ethernet's CRC catches most damage on the wire; the IP checksum mainly guards against bugs in routers and hosts.

TCP and UDP checksums also cover a *pseudo-header* of fields from the IP header (the two addresses, the protocol, and the length), so that a segment delivered to the wrong address fails the check:

```c
uint32_t pseudo_header_sum(uint32_t src, uint32_t dst, uint8_t proto, uint16_t len)
{
    return (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) + proto + len;
}
```

## ICMP echo

`ping` sends an ICMP echo request (type 8) and expects an echo reply (type 0) carrying the same identifier, sequence number, and data. Replying is copying the message, changing the type, and recomputing the checksum:

```c
static void icmp_input(netstack_t *s, uint32_t src, const uint8_t *p, size_t len)
{
    if (len < 8 || p[0] != 8 || checksum(p, len, 0) != 0) {
        return; /* not an echo request, or damaged */
    }
    uint8_t reply[ETH_MTU];
    memcpy(reply, p, len);
    reply[0] = 0;
    put16(reply + 2, 0);
    put16(reply + 2, checksum(reply, len, 0));
    if (ip_send(s, src, PROTO_ICMP, reply, len) == 0) {
        s->stats.pings++;
    }
}
```

## UDP echo

UDP adds ports and a checksum to IP, and nothing else: no connection, no ordering, no retransmission. A datagram to port 7 goes back to its sender with the ports swapped:

```c
static void udp_input(netstack_t *s, uint32_t src, uint32_t dst, const uint8_t *p, size_t len)
{
    if (len < UDP_HLEN || get16(p + 4) != len) {
        return;
    }
    uint16_t sum = get16(p + 6);
    if (sum != 0 && checksum(p, len, pseudo_header_sum(src, dst, PROTO_UDP, (uint16_t)len)) != 0) {
        return; /* 0 means the sender did not compute one */
    }
    if (get16(p + 2) != ECHO_PORT) {
        return;
    }
    uint8_t reply[ETH_MTU];
    memcpy(reply, p, len);
    put16(reply, ECHO_PORT); /* from our port */
    memcpy(reply + 2, p, 2); /* to theirs */
    put16(reply + 6, 0);
    uint16_t c = checksum(reply, len, pseudo_header_sum(dst, src, PROTO_UDP, (uint16_t)len));
    put16(reply + 6, c == 0 ? 0xffff : c); /* a computed 0 is sent as all ones */
    if (ip_send(s, src, PROTO_UDP, reply, len) == 0) {
        s->stats.udp_echoes++;
    }
}
```

Two details come from the UDP specification. A checksum of 0 means "not computed", which IPv4 allows, so it is not checked; and a computed checksum that happens to be 0 is sent as 0xffff, its equivalent in ones' complement, so that it is not mistaken for "none".
