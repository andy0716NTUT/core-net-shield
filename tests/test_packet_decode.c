/* No sockets, privileges or kernel execution; actual production decoder. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../kernel/packet_decode.h"

static unsigned int cases;

static void base(unsigned char *p, unsigned int ihl, unsigned int total,
                 unsigned int proto)
{
    memset(p, 0, 128);
    p[0] = (unsigned char)(0x40 | (ihl / 4));
    p[2] = (unsigned char)(total >> 8);
    p[3] = (unsigned char)total;
    p[9] = (unsigned char)proto;
    p[ihl] = 0x30; p[ihl + 1] = 0x39; /* 12345 */
    p[ihl + 2] = 0x01; p[ihl + 3] = 0xbb; /* 443 */
    if (proto == 6)
        p[ihl + 12] = 0x50;
    if (proto == 17)
        p[ihl + 5] = 8;
}

static void check(const unsigned char *p, unsigned int prefix,
                  unsigned int length, int expected)
{
    struct ng_decoded out = {123, 123, 123, 123};
    int result = ng_decode_ipv4(p, prefix, length, &out);
    assert((result == 0) == (expected == 0));
    if (result < 0)
        assert(out.ip_length == 123 && out.protocol == 123 &&
               out.src_port == 123 && out.dst_port == 123);
    cases++;
}

int main(void)
{
    unsigned char p[128];
    struct ng_decoded out;
    unsigned int i, j, seed = 0x4e475632;

    check(NULL, 0, 0, -1);
    assert(ng_decode_ipv4(p, 0, 0, NULL) < 0);
    base(p, 20, 40, 6);
    check(p, 40, 40, 0);
    assert(ng_decode_ipv4(p, 40, 40, &out) == 0);
    assert(out.src_port == 12345 && out.dst_port == 443 && out.protocol == 6);
    for (i = 0; i < 40; i++) {
        check(p, i, 40, -1);
        check(p, 40, i, -1);
    }
    p[0] = 0x65; check(p, 40, 40, -1);
    p[0] = 0x44; check(p, 40, 40, -1);
    base(p, 60, 80, 6); check(p, 80, 80, 0);
    check(p, 79, 80, -1);
    p[3] = 59; check(p, 80, 80, -1);
    base(p, 20, 40, 6);
    p[6] = 0x20; check(p, 40, 40, -1); /* first fragment */
    p[6] = 0; p[7] = 1; check(p, 40, 40, -1); /* later fragment */
    p[7] = 0; p[6] = 0x80; check(p, 40, 40, -1); /* reserved */
    p[6] = 0x40; check(p, 40, 40, 0); /* DF */
    p[32] = 0x40; check(p, 40, 40, -1); /* TCP doff too short */
    p[32] = 0x60; check(p, 40, 40, -1); /* TCP options truncated */
    base(p, 20, 80, 6); p[32] = 0xf0; check(p, 40, 80, 0);
    base(p, 20, 28, 17); check(p, 28, 28, 0);
    p[25] = 7; check(p, 28, 28, -1);
    p[25] = 9; check(p, 28, 28, -1);
    base(p, 20, 28, 1); check(p, 28, 28, 0);
    assert(ng_decode_ipv4(p, 28, 28, &out) == 0 && out.dst_port == 0);
    p[3] = 27; check(p, 28, 28, -1);
    base(p, 20, 28, 99); check(p, 28, 28, -1);
    /* Exact allocations catch reads beyond the advertised prefix under ASan.
     * Deterministic bounded mutation is offline, with no generated traffic. */
    for (i = 0; i < 20000; i++) {
        unsigned int n = i % 81;
        unsigned char *tiny = malloc(n ? n : 1);
        assert(tiny);
        for (j = 0; j < n; j++) {
            seed = seed * 1664525U + 1013904223U;
            tiny[j] = (unsigned char)(seed >> 24);
        }
        (void)ng_decode_ipv4(tiny, n, i % 129, &out);
        free(tiny);
    }
    printf("PASS: %u boundary cases; 20000 bounded offline mutations\n", cases);
    return 0;
}
