#ifndef NETGUARD_EVENT_QUEUE_H
#define NETGUARD_EVENT_QUEUE_H

#define NG_EVENT_CAPACITY 128U
#define NG_EVENT_LINE 512U

/* Caller supplies synchronization. Static storage; no allocation in ingress. */
struct ng_event_queue {
    char lines[NG_EVENT_CAPACITY][NG_EVENT_LINE];
    unsigned int lengths[NG_EVENT_CAPACITY];
    unsigned int head, tail, count;
};

static inline int ng_event_push(struct ng_event_queue *q, const char *line,
                                unsigned int length)
{
    unsigned int i;
    if (!q || !line || length >= NG_EVENT_LINE || q->count >= NG_EVENT_CAPACITY)
        return -1;
    for (i = 0; i < length; i++)
        q->lines[q->tail][i] = line[i];
    q->lines[q->tail][length] = '\0';
    q->lengths[q->tail] = length;
    q->tail = (q->tail + 1) % NG_EVENT_CAPACITY;
    q->count++;
    return 0;
}

/* out has NG_EVENT_LINE bytes. Returns copied length, or -1 if empty. */
static inline int ng_event_pop(struct ng_event_queue *q, char *out)
{
    unsigned int i, length;
    if (!q || !out || !q->count)
        return -1;
    length = q->lengths[q->head];
    for (i = 0; i <= length; i++)
        out[i] = q->lines[q->head][i];
    q->head = (q->head + 1) % NG_EVENT_CAPACITY;
    q->count--;
    return (int)length;
}

#endif
