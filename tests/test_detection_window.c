#include <assert.h>
#include <stdio.h>
#include "../kernel/detection_window.h"

int main(void)
{
    struct ng_rate_window rate = {0};
    struct ng_port_window ports = {0};
    unsigned int i;
    int alerts = 0;

    /* Slow traffic cannot accumulate for seconds and be mislabeled as PPS. */
    for (i = 0; i < 2000; i++)
        alerts += ng_observe_rate(&rate, 60, i * 10ULL, 1000, 1000);
    assert(alerts == 0 && rate.count <= 100);
    rate = (struct ng_rate_window){0};
    for (i = 0; i < 1000; i++)
        alerts += ng_observe_rate(&rate, 60, 999, 1000, 1000);
    assert(alerts == 1 && rate.count == 1000 && rate.bytes == 60000);
    assert(!ng_observe_rate(&rate, 60, 999, 1000, 1000));
    assert(!ng_observe_rate(&rate, 60, 1000, 1000, 1000));
    assert(rate.count == 1 && rate.bytes == 60 && !rate.alerted);
    assert(!ng_observe_rate(&rate, 60, 1000000, 1000, 1000));
    assert(rate.count == 1);
    rate.count = ~0ULL; rate.bytes = ~0ULL - 1; rate.alerted = 1;
    assert(!ng_observe_rate(&rate, 60, 1000000, 1000, 1000));
    assert(rate.count == ~0ULL && rate.bytes == ~0ULL);

    alerts = 0;
    for (i = 0; i < 20; i++)
        alerts += ng_observe_port(&ports, (unsigned short)i, 9999, 10000, 20);
    assert(alerts == 1 && ports.count == 20);
    for (i = 0; i < 200; i++)
        alerts += ng_observe_port(&ports, (unsigned short)i, 9999, 10000, 20);
    assert(alerts == 1 && ports.count == NG_MAX_PORTS);
    assert(!ng_observe_port(&ports, 443, 10000, 10000, 20));
    assert(ports.count == 1 && ports.ports[0] == 443 && !ports.alerted);
    assert(!ng_observe_port(&ports, 443, 10001, 10000, 20));
    assert(ports.count == 1);
    assert(!ng_window_expired(60000, 1, 60000));
    assert(ng_window_expired(60001, 1, 60000));
    puts("PASS: slow traffic, threshold, exact boundary, idle gap, suppression, bounded ports, saturation");
    return 0;
}
