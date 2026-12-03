#ifndef NETGUARD_PACKET_DECODE_H
#define NETGUARD_PACKET_DECODE_H

/* Pure byte decoder shared with offline C tests. No skb or host byte order
 * assumptions. At most IPv4's 60-byte header + TCP's 20-byte base are read. */
#define NG_HEADER_BYTES 80U

struct ng_decoded {
    unsigned int ip_length;
    unsigned int protocol;
    unsigned int src_port;
    unsigned int dst_port;
};

static inline unsigned int ng_be16(const unsigned char *p)
{
    return ((unsigned int)p[0] << 8) | p[1];
}

/* available is the copied header prefix; packet_length is the skb's full IPv4
 * extent, including nonlinear data. Output is untouched for rejected input. */
static inline int ng_decode_ipv4(const unsigned char *data,
                                 unsigned int available,
                                 unsigned int packet_length,
                                 struct ng_decoded *out)
{
    unsigned int ihl, total, payload, proto, transport, source = 0, dest = 0;

    if (!data || !out || available < 20 || packet_length < 20)
        return -1;
    if ((data[0] >> 4) != 4 || (data[0] & 15) < 5)
        return -1;
    ihl = (data[0] & 15) * 4U;
    total = ng_be16(data + 2);
    if (ihl > available || total < ihl || total > packet_length)
        return -1;
    /* Skip first and subsequent fragments: never treat fragment payload as
     * complete TCP/UDP headers. Reserved flag is also malformed. DF is valid. */
    if (ng_be16(data + 6) & 0xbfffU)
        return -1;
    payload = total - ihl;
    proto = data[9];
    switch (proto) {
    case 6: /* TCP */
        if (payload < 20 || available - ihl < 20)
            return -1;
        transport = (data[ihl + 12] >> 4) * 4U;
        if (transport < 20 || transport > payload)
            return -1;
        source = ng_be16(data + ihl);
        dest = ng_be16(data + ihl + 2);
        break;
    case 17: /* UDP */
        if (payload < 8 || available - ihl < 8)
            return -1;
        transport = ng_be16(data + ihl + 4);
        if (transport < 8 || transport > payload)
            return -1;
        source = ng_be16(data + ihl);
        dest = ng_be16(data + ihl + 2);
        break;
    case 1: /* ICMP base header */
        if (payload < 8 || available - ihl < 8)
            return -1;
        break;
    default:
        return -1;
    }
    out->ip_length = total;
    out->protocol = proto;
    out->src_port = source;
    out->dst_port = dest;
    return 0;
}

#endif
