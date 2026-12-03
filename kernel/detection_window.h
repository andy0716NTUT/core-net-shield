#ifndef NETGUARD_DETECTION_WINDOW_H
#define NETGUARD_DETECTION_WINDOW_H

#define NG_MAX_PORTS 64U

struct ng_port_window {
    unsigned short ports[NG_MAX_PORTS];
    unsigned int count;
    unsigned long long start_ms;
    int alerted;
};

struct ng_rate_window {
    unsigned long long count, bytes, start_ms;
    int alerted;
};

static inline int ng_window_expired(unsigned long long now,
                                    unsigned long long start,
                                    unsigned long long duration)
{
    return now < start || now - start >= duration;
}

/* Fixed windows anchored on first observation, not sliding windows. */
static inline int ng_observe_port(struct ng_port_window *w, unsigned short port,
                                  unsigned long long now, unsigned int duration,
                                  unsigned int threshold)
{
    unsigned int i;
    if (ng_window_expired(now, w->start_ms, duration)) {
        w->start_ms = now;
        w->count = 0;
        w->alerted = 0;
    }
    for (i = 0; i < w->count; i++)
        if (w->ports[i] == port)
            return 0;
    if (w->count < NG_MAX_PORTS)
        w->ports[w->count++] = port;
    if (!w->alerted && w->count >= threshold) {
        w->alerted = 1;
        return 1;
    }
    return 0;
}

static inline int ng_observe_rate(struct ng_rate_window *w, unsigned int bytes,
                                  unsigned long long now, unsigned int duration,
                                  unsigned int threshold)
{
    if (ng_window_expired(now, w->start_ms, duration)) {
        w->start_ms = now;
        w->count = 0;
        w->bytes = 0;
        w->alerted = 0;
    }
    if (w->count != ~0ULL)
        w->count++;
    w->bytes = w->bytes > ~0ULL - bytes ? ~0ULL : w->bytes + bytes;
    if (!w->alerted && w->count >= threshold) {
        w->alerted = 1;
        return 1;
    }
    return 0;
}

#endif
