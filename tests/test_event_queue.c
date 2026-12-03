#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "../kernel/event_queue.h"

static struct ng_event_queue queue;

int main(void)
{
    char input[NG_EVENT_LINE + 1], output[NG_EVENT_LINE];
    unsigned int i, cycle;
    assert(ng_event_pop(&queue, output) == -1);
    for (cycle = 0; cycle < 10; cycle++) {
        for (i = 0; i < NG_EVENT_CAPACITY; i++) {
            int n = snprintf(input, sizeof(input), "event-%u-%u", cycle, i);
            assert(ng_event_push(&queue, input, (unsigned int)n) == 0);
        }
        assert(queue.count == NG_EVENT_CAPACITY);
        assert(ng_event_push(&queue, "lost", 4) == -1);
        for (i = 0; i < NG_EVENT_CAPACITY; i++) {
            snprintf(input, sizeof(input), "event-%u-%u", cycle, i);
            assert(ng_event_pop(&queue, output) == (int)strlen(input));
            assert(!strcmp(input, output));
        }
        assert(!queue.count);
    }
    memset(input, 'x', sizeof(input));
    assert(ng_event_push(&queue, input, NG_EVENT_LINE) == -1);
    assert(ng_event_push(&queue, input, NG_EVENT_LINE - 1) == 0);
    assert(ng_event_pop(&queue, output) == NG_EVENT_LINE - 1);
    assert(output[NG_EVENT_LINE - 1] == '\0');
    assert(ng_event_pop(&queue, output) == -1);
    puts("PASS: empty, FIFO, 128-item bound, full rejection, wraparound, maximum line");
    return 0;
}
