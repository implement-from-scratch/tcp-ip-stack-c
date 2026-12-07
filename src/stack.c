#include "stack.h"

#include "net.h"

#include <stdlib.h>
#include <string.h>

static const uint8_t BROADCAST[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};

void stack_init(netstack_t *s,
                uint32_t ip,
                const uint8_t mac[6],
                output_fn out,
                void *ctx,
                uint32_t seed)
{
    memset(s, 0, sizeof(*s));
    s->ip = ip;
    memcpy(s->mac, mac, 6);
    s->output = out;
    s->output_ctx = ctx;
    s->rng = seed != 0 ? seed : 1;
}

void stack_free(netstack_t *s)
{
    for (int i = 0; i < MAX_CONNS; i++) {
        free(s->conns[i]);
        s->conns[i] = NULL;
    }
}

static void
send_frame(netstack_t *s, const uint8_t dst[6], uint16_t type, const uint8_t *payload, size_t len)
{
    uint8_t frame[FRAME_MAX];
    if (len > ETH_MTU) {
        return;
    }
    memcpy(frame, dst, 6);
    memcpy(frame + 6, s->mac, 6);
    put16(frame + 12, type);
    memcpy(frame + ETH_HLEN, payload, len);
    s->output(s->output_ctx, frame, ETH_HLEN + len);
    s->stats.frames_out++;
}

/* ---- ARP ------------------------------------------------------------------- */

/*
 * ARP (RFC 826) maps an IPv4 address to an Ethernet address on the local
 * network. To send to 10.0.0.1, a host broadcasts "who has 10.0.0.1?", and
 * the owner answers with its MAC address. The packet, for Ethernet and IPv4:
 *
 *   | hw type 1 | proto 0x0800 | hlen 6 | plen 4 | op: 1 request, 2 reply |
 *   | sender MAC | sender IP | target MAC | target IP |
 */
#define ARP_LEN 28

static const uint8_t *arp_lookup(const netstack_t *s, uint32_t ip)
{
    for (int i = 0; i < ARP_CACHE; i++) {
        if (s->arp[i].ip == ip && ip != 0) {
            return s->arp[i].mac;
        }
    }
    return NULL;
}

static void arp_learn(netstack_t *s, uint32_t ip, const uint8_t mac[6])
{
    for (int i = 0; i < ARP_CACHE; i++) {
        if (s->arp[i].ip == ip) {
            memcpy(s->arp[i].mac, mac, 6);
            return;
        }
    }
    s->arp[s->arp_next].ip = ip;
    memcpy(s->arp[s->arp_next].mac, mac, 6);
    s->arp_next = (s->arp_next + 1) % ARP_CACHE;
}

static void arp_send(netstack_t *s, uint16_t op, const uint8_t *target_mac, uint32_t target_ip)
{
    uint8_t p[ARP_LEN];
    put16(p, 1);
    put16(p + 2, ETHERTYPE_IPV4);
    p[4] = 6;
    p[5] = 4;
    put16(p + 6, op);
    memcpy(p + 8, s->mac, 6);
    put32(p + 14, s->ip);
    memcpy(p + 18, target_mac, 6);
    put32(p + 24, target_ip);
    send_frame(s, op == 1 ? BROADCAST : target_mac, ETHERTYPE_ARP, p, ARP_LEN);
}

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

/* ---- IPv4 ------------------------------------------------------------------ */

int ip_send(netstack_t *s, uint32_t dst, uint8_t proto, const uint8_t *payload, size_t len)
{
    const uint8_t *mac = arp_lookup(s, dst);
    if (mac == NULL) {
        /* Ask, and drop this packet: TCP will retransmit, and ICMP and UDP
         * do not promise delivery. */
        static const uint8_t zero[6] = {0};
        arp_send(s, 1, zero, dst);
        return -1;
    }
    uint8_t packet[ETH_MTU];
    if (len > ETH_MTU - IP_HLEN) {
        return -1;
    }
    packet[0] = 0x45; /* version 4, header of 5 words */
    packet[1] = 0;
    put16(packet + 2, (uint16_t)(IP_HLEN + len));
    put16(packet + 4, s->ip_id++);
    put16(packet + 6, 0x4000); /* don't fragment */
    packet[8] = 64;            /* time to live */
    packet[9] = proto;
    put16(packet + 10, 0);
    put32(packet + 12, s->ip);
    put32(packet + 16, dst);
    put16(packet + 10, checksum(packet, IP_HLEN, 0));
    memcpy(packet + IP_HLEN, payload, len);
    send_frame(s, mac, ETHERTYPE_IPV4, packet, IP_HLEN + len);
    return 0;
}

/* ICMP echo (ping): send back the same message with type 0, "reply". */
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

/* UDP: a datagram to port 7 comes back to its sender. */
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

void stack_tick(netstack_t *s, long now)
{
    s->now = now;
    tcp_poll(s);
}
