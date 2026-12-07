#include "net.h"

/* Adds the data to a running 32-bit sum of 16-bit words; an odd last byte
 * is padded with a zero byte. */
static uint32_t sum_words(const uint8_t *data, size_t len, uint32_t sum)
{
    for (size_t i = 0; i + 1 < len; i += 2) {
        sum += get16(data + i);
    }
    if (len % 2 != 0) {
        sum += (uint32_t)data[len - 1] << 8;
    }
    return sum;
}

uint16_t checksum(const uint8_t *data, size_t len, uint32_t initial)
{
    uint32_t sum = sum_words(data, len, initial);
    /* Ones' complement addition: carries out of the top wrap around. */
    while (sum >> 16) {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    return (uint16_t)~sum;
}

uint32_t pseudo_header_sum(uint32_t src, uint32_t dst, uint8_t proto, uint16_t len)
{
    return (src >> 16) + (src & 0xffff) + (dst >> 16) + (dst & 0xffff) + proto + len;
}
