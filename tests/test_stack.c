/* Unit tests for the stack, driven with hand-built frames: no device, no
 * root. The test plays the peer at 10.0.0.1 and checks every reply. */
#include "check.h"
#include "net.h"
#include "stack.h"

#include <stdio.h>
#include <string.h>

#define PEER_IP 0x0a000001u
#define OUR_IP 0x0a000002u
static const uint8_t PEER_MAC[6] = {0x02, 0, 0, 0, 0, 0x01};
static const uint8_t OUR_MAC[6] = {0x02, 0, 0, 0, 0, 0x02};

#define MAX_OUT 64
static uint8_t g_out[MAX_OUT][FRAME_MAX];
static size_t g_out_len[MAX_OUT];
static int g_nout;
static netstack_t g_s;
static long g_now = 1000;

static void capture(void *ctx, const uint8_t *frame, size_t len)
{
    (void)ctx;
    CHECK(g_nout < MAX_OUT && len <= FRAME_MAX);
    memcpy(g_out[g_nout], frame, len);
    g_out_len[g_nout++] = len;
}

static void input(const uint8_t *frame, size_t len)
{
    g_nout = 0;
    stack_input(&g_s, frame, len, g_now);
}

/* An IPv4 frame from the peer to us. */
static size_t ip_frame(uint8_t *f, uint8_t proto, const uint8_t *payload, size_t len)
{
    memcpy(f, OUR_MAC, 6);
    memcpy(f + 6, PEER_MAC, 6);
    put16(f + 12, ETHERTYPE_IPV4);
    uint8_t *ip = f + ETH_HLEN;
    memset(ip, 0, IP_HLEN);
    ip[0] = 0x45;
    put16(ip + 2, (uint16_t)(IP_HLEN + len));
    ip[8] = 64;
    ip[9] = proto;
    put32(ip + 12, PEER_IP);
    put32(ip + 16, OUR_IP);
    put16(ip + 10, checksum(ip, IP_HLEN, 0));
    memcpy(ip + IP_HLEN, payload, len);
    return ETH_HLEN + IP_HLEN + len;
}

static void send_tcp(uint16_t sport,
                     uint16_t dport,
                     uint32_t seq,
                     uint32_t ack,
                     uint8_t flags,
                     const char *data,
                     bool mss)
{
    uint8_t seg[ETH_MTU];
    size_t hlen = TCP_HLEN + (mss ? 4 : 0);
    size_t len = data ? strlen(data) : 0;
    memset(seg, 0, hlen);
    put16(seg, sport);
    put16(seg + 2, dport);
    put32(seg + 4, seq);
    put32(seg + 8, ack);
    seg[12] = (uint8_t)(hlen / 4 << 4);
    seg[13] = flags;
    put16(seg + 14, 65535);
    if (mss) {
        seg[20] = 2;
        seg[21] = 4;
        put16(seg + 22, 1460);
    }
    if (len > 0) {
        memcpy(seg + hlen, data, len); /* data may be NULL when len is 0 */
    }
    put16(seg + 16,
          checksum(seg,
                   hlen + len,
                   pseudo_header_sum(PEER_IP, OUR_IP, PROTO_TCP, (uint16_t)(hlen + len))));
    uint8_t f[FRAME_MAX];
    size_t n = ip_frame(f, PROTO_TCP, seg, hlen + len);
    input(f, n);
}

/* Fields of TCP segment k of the last output. */
typedef struct {
    uint32_t seq, ack;
    uint8_t flags;
    const uint8_t *data;
    size_t len;
    bool has_mss;
} out_seg_t;

static out_seg_t out_tcp(int k)
{
    const uint8_t *ip = g_out[k] + ETH_HLEN;
    CHECK(get16(g_out[k] + 12) == ETHERTYPE_IPV4 && ip[9] == PROTO_TCP);
    CHECK(checksum(ip, IP_HLEN, 0) == 0);
    size_t total = get16(ip + 2) - IP_HLEN;
    const uint8_t *t = ip + IP_HLEN;
    CHECK(checksum(t, total, pseudo_header_sum(OUR_IP, PEER_IP, PROTO_TCP, (uint16_t)total)) == 0);
    size_t hlen = (size_t)(t[12] >> 4) * 4;
    out_seg_t o = {get32(t + 4), get32(t + 8), t[13], t + hlen, total - hlen, hlen > TCP_HLEN};
    return o;
}

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

static void test_checksum(void)
{
    /* RFC 1071's example: the sum is 0xddf2, so the checksum is 0x220d. */
    const uint8_t data[] = {0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7};
    CHECK(checksum(data, sizeof(data), 0) == 0x220d);
    /* Data followed by its own checksum sums to zero. */
    uint8_t with[10];
    memcpy(with, data, 8);
    put16(with + 8, 0x220d);
    CHECK(checksum(with, 10, 0) == 0);
}

static void test_arp(void)
{
    uint8_t f[60] = {0};
    memset(f, 0xff, 6);
    memcpy(f + 6, PEER_MAC, 6);
    put16(f + 12, ETHERTYPE_ARP);
    uint8_t *a = f + ETH_HLEN;
    put16(a, 1);
    put16(a + 2, ETHERTYPE_IPV4);
    a[4] = 6;
    a[5] = 4;
    put16(a + 6, 1); /* who has 10.0.0.2? tell 10.0.0.1 */
    memcpy(a + 8, PEER_MAC, 6);
    put32(a + 14, PEER_IP);
    put32(a + 24, OUR_IP);
    input(f, sizeof(f));
    CHECK(g_nout == 1);
    const uint8_t *r = g_out[0] + ETH_HLEN;
    CHECK(memcmp(g_out[0], PEER_MAC, 6) == 0 && get16(g_out[0] + 12) == ETHERTYPE_ARP);
    CHECK(get16(r + 6) == 2 && memcmp(r + 8, OUR_MAC, 6) == 0 && get32(r + 14) == OUR_IP);
    CHECK(get32(r + 24) == PEER_IP);
    /* A request for someone else gets no answer. */
    put32(a + 24, 0x0a000009u);
    input(f, sizeof(f));
    CHECK(g_nout == 0);
}

static void test_ip_and_icmp(void)
{
    uint8_t ping[13] = {8, 0, 0, 0, 0x12, 0x34, 0, 1, 'h', 'e', 'l', 'l', 'o'};
    put16(ping + 2, checksum(ping, sizeof(ping), 0)); /* odd length: padded */
    uint8_t f[FRAME_MAX];
    size_t n = ip_frame(f, PROTO_ICMP, ping, sizeof(ping));
    input(f, n);
    CHECK(g_nout == 1);
    const uint8_t *ip = g_out[0] + ETH_HLEN;
    const uint8_t *reply = ip + IP_HLEN;
    CHECK(get32(ip + 16) == PEER_IP && checksum(ip, IP_HLEN, 0) == 0);
    CHECK(reply[0] == 0 && checksum(reply, sizeof(ping), 0) == 0);
    CHECK(memcmp(reply + 4, ping + 4, sizeof(ping) - 4) == 0);

    /* A damaged IP header is dropped. */
    f[ETH_HLEN + 8] = 1; /* change the TTL without fixing the checksum */
    size_t dropped = g_s.stats.dropped;
    input(f, n);
    CHECK(g_nout == 0 && g_s.stats.dropped == dropped + 1);
}

static void test_udp(void)
{
    uint8_t d[8 + 4] = {0x30, 0x39, 0, 7, 0, 12, 0, 0, 'e', 'c', 'h', 'o'};
    put16(d + 6, checksum(d, sizeof(d), pseudo_header_sum(PEER_IP, OUR_IP, PROTO_UDP, 12)));
    uint8_t f[FRAME_MAX];
    size_t n = ip_frame(f, PROTO_UDP, d, sizeof(d));
    input(f, n);
    CHECK(g_nout == 1);
    const uint8_t *u = g_out[0] + ETH_HLEN + IP_HLEN;
    CHECK(get16(u) == 7 && get16(u + 2) == 12345 && memcmp(u + 8, "echo", 4) == 0);
    CHECK(checksum(u, 12, pseudo_header_sum(OUR_IP, PEER_IP, PROTO_UDP, 12)) == 0);
    put16(d + 2, 9); /* another port: nothing */
    put16(d + 6, 0); /* no checksum: allowed for UDP over IPv4 */
    n = ip_frame(f, PROTO_UDP, d, sizeof(d));
    input(f, n);
    CHECK(g_nout == 0);
}

/* A handshake on port 40000 -> 7; returns our initial sequence number. */
static uint32_t connect_from(uint16_t port, uint32_t seq)
{
    send_tcp(port, 7, seq, 0, F_SYN, NULL, true);
    CHECK(g_nout == 1);
    out_seg_t sa = out_tcp(0);
    CHECK(sa.flags == (F_SYN | F_ACK) && sa.ack == seq + 1 && sa.has_mss);
    send_tcp(port, 7, seq + 1, sa.seq + 1, F_ACK, NULL, false);
    CHECK(g_nout == 0); /* a bare ACK needs no answer */
    return sa.seq;
}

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

static void test_tcp_refused_and_reset(void)
{
    send_tcp(40001, 80, 5000, 0, F_SYN, NULL, false);
    CHECK(g_nout == 1);
    out_seg_t r = out_tcp(0);
    CHECK(r.flags == (F_RST | F_ACK) && r.ack == 5001);

    uint32_t iss = connect_from(40002, 7000);
    (void)iss;
    send_tcp(40002, 7, 7001, 0, F_RST, NULL, false);
    for (int i = 0; i < MAX_CONNS; i++) {
        CHECK(g_s.conns[i] == NULL);
    }
}

static void test_tcp_out_of_order(void)
{
    uint32_t iss = connect_from(40003, 100);
    send_tcp(40003, 7, 111, iss + 1, F_ACK, "later", false); /* 10 bytes missing before it */
    CHECK(g_nout == 1 && out_tcp(0).ack == 101 && out_tcp(0).len == 0); /* a duplicate ACK */
    /* The gap is filled: the queued segment joins it, and all 15 bytes are
     * acknowledged and echoed at once. */
    send_tcp(40003, 7, 101, iss + 1, F_ACK, "0123456789", false);
    CHECK(g_nout == 2 && out_tcp(0).ack == 116 && out_tcp(1).len == 15);
    CHECK(memcmp(out_tcp(1).data, "0123456789later", 15) == 0);
    /* A probe with an old sequence number (as Linux probes a zero window)
     * gets an ACK with our window; a bare ACK where we expect one does not. */
    send_tcp(40003, 7, 115, iss + 16, F_ACK, NULL, false);
    CHECK(g_nout == 1 && out_tcp(0).ack == 116 && out_tcp(0).len == 0);
    send_tcp(40003, 7, 116, iss + 16, F_ACK, NULL, false);
    CHECK(g_nout == 0);
    send_tcp(40003, 7, 116, iss + 16, F_RST, NULL, false); /* in the window: closes it */
}

static void test_tcp_retransmission(void)
{
    uint32_t iss = connect_from(40004, 500);
    send_tcp(40004, 7, 501, iss + 1, F_ACK, "abc", false); /* echoed, then never acknowledged */
    CHECK(g_nout == 2 && out_tcp(1).len == 3);
    size_t before = g_s.stats.retransmissions;
    g_nout = 0;
    g_now += 999;
    stack_tick(&g_s, g_now);
    CHECK(g_nout == 0); /* not yet: the first timeout is one second */
    g_now += 2;
    stack_tick(&g_s, g_now);
    CHECK(g_nout == 1 && g_s.stats.retransmissions == before + 1);
    out_seg_t again = out_tcp(0);
    CHECK(again.seq == iss + 1 && again.len == 3 && memcmp(again.data, "abc", 3) == 0);

    /* Three duplicate ACKs resend at once, without waiting. */
    send_tcp(40004, 7, 504, iss + 1, F_ACK, "def", false);
    for (int k = 0; k < 3; k++) {
        send_tcp(40004, 7, 504, iss + 1, F_ACK, NULL, false);
    }
    CHECK(g_s.stats.fast_retransmits == 1 && g_nout >= 1 && out_tcp(0).seq == iss + 1);
    send_tcp(40004, 7, 507, iss + 1, F_RST, NULL, false);
}

int main(void)
{
    stack_init(&g_s, OUR_IP, OUR_MAC, capture, NULL, 12345);
    test_checksum();
    test_arp(); /* first: the stack learns the peer's MAC address */
    test_ip_and_icmp();
    test_udp();
    test_tcp_echo_and_close();
    test_tcp_refused_and_reset();
    test_tcp_out_of_order();
    test_tcp_retransmission();
    stack_free(&g_s);
    printf("stack tests passed\n");
    return 0;
}
