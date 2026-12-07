#ifndef NET_H
#define NET_H

#include <stddef.h>
#include <stdint.h>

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

#define ETH_HLEN 14
#define ETH_MTU 1500
#define FRAME_MAX (ETH_HLEN + ETH_MTU)
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_ARP 0x0806

#define IP_HLEN 20
#define PROTO_ICMP 1
#define PROTO_TCP 6
#define PROTO_UDP 17

#define TCP_HLEN 20
#define UDP_HLEN 8

static inline uint16_t get16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static inline uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static inline void put16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

static inline void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

/* The Internet checksum (RFC 1071): the ones' complement of the ones'
 * complement sum of the data as 16-bit words. initial is a partial sum to
 * continue from (for TCP and UDP, the pseudo-header's). */
uint16_t checksum(const uint8_t *data, size_t len, uint32_t initial);

/* The partial sum of the pseudo-header that TCP and UDP checksums cover:
 * source and destination address, protocol, and segment length. */
uint32_t pseudo_header_sum(uint32_t src, uint32_t dst, uint8_t proto, uint16_t len);

#endif /* NET_H */
