# Chapter 02: Ethernet and ARP

## Frames

On an Ethernet network every interface has a 6-byte hardware address, its MAC address, and every frame says which interface it is for:

```c
/*
 * Wire formats. Every multi-byte field on the wire is big-endian ("network
 * byte order"); the get/put helpers convert, so no struct is ever laid
 * over packet bytes (that would depend on the compiler's padding and on
 * the bytes being aligned).
 *
 *  Ethernet frame:
 *  +-------------+-------------+-----------+------------------------------+
 *  | dst MAC (6) | src MAC (6) | type (2)  | payload: ARP or IPv4 packet  |
 *  +-------------+-------------+-----------+------------------------------+
 *
 *  IPv4 header (20 bytes, no options):
 *  | ver/ihl | tos | total length | id | flags/fragment | ttl | proto | checksum |
 *  | source address | destination address |
 */
```

Multi-byte fields on the wire are big-endian. The code never lays a C struct over packet bytes, which would depend on the compiler's padding and on the bytes being aligned; it reads and writes fields with small helpers:

```c
static inline uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}
```

`stack_input` looks at the destination address first. A frame for another interface, or anything other than ARP and IPv4 (the kernel sends IPv6 neighbor discovery on every new interface), is ignored:

```c
void stack_input(netstack_t *s, const uint8_t *frame, size_t len, long now)
{
    s->now = now;
    s->stats.frames_in++;
    if (len < ETH_HLEN) {
        return;
    }
    if (memcmp(frame, s->mac, 6) != 0 && memcmp(frame, BROADCAST, 6) != 0) {
        return; /* for another host */
    }
    switch (get16(frame + 12)) {
        case ETHERTYPE_ARP:
            arp_input(s, frame + ETH_HLEN, len - ETH_HLEN);
            break;
        case ETHERTYPE_IPV4:
            ip_input(s, frame + ETH_HLEN, len - ETH_HLEN);
            break;
        default:
            break; /* IPv6 and others */
    }
    tcp_poll(s); /* input may have made data ready to send */
}
```

`ustack`'s own MAC address is `02:00:00:00:00:02`. The 2 in the first byte sets the "locally administered" bit: the address was not assigned by a manufacturer, so it cannot clash with a real card's.

## ARP

IP packets are addressed by IP address, but an Ethernet frame needs a MAC address. ARP (RFC 826) connects the two. A host that wants to send to 192.168.77.2 broadcasts "who has 192.168.77.2? tell 192.168.77.1", and the owner answers:

```c
static void arp_input(netstack_t *s, const uint8_t *p, size_t len)
{
    if (len < ARP_LEN || get16(p) != 1 || get16(p + 2) != ETHERTYPE_IPV4 || p[4] != 6 ||
        p[5] != 4) {
        return;
    }
    uint16_t op = get16(p + 6);
    uint32_t sender_ip = get32(p + 14);
    uint32_t target_ip = get32(p + 24);
    /* Whoever asks for us is about to send to us: remember them. */
    if (target_ip == s->ip || arp_lookup(s, sender_ip) != NULL) {
        arp_learn(s, sender_ip, p + 8);
    }
    if (op == 1 && target_ip == s->ip) {
        arp_send(s, 2, p + 8, sender_ip);
        s->stats.arp_replies++;
    }
}
```

The request carries the asker's own addresses, and the answerer remembers them: whoever asks for us is about to send to us, and we will need their MAC address to reply. That is why `ustack` rarely has to ask anything itself. When it does not know a destination's MAC address, `ip_send` broadcasts a request and drops the packet, relying on the layer above to try again:

```c
int ip_send(netstack_t *s, uint32_t dst, uint8_t proto, const uint8_t *payload, size_t len)
{
    const uint8_t *mac = arp_lookup(s, dst);
    if (mac == NULL) {
        /* Ask, and drop this packet: TCP will retransmit, and ICMP and UDP
         * do not promise delivery. */
        static const uint8_t zero[6] = {0};
        arp_send(s, 1, zero, dst);
        return -1;
```

The cache is a fixed table of 16 entries, replaced in turn. A real stack also expires entries, so that a host that changes its card (or a machine that takes over an address) is noticed.
