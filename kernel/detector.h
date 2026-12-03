#ifndef DETECTOR_H
#define DETECTOR_H

#include <linux/types.h>
#include <linux/atomic.h>
#include "packet_hook.h"
#include "detection_window.h"

#define PORTSCAN_TIME_WINDOW_SEC 10
#define PORTSCAN_PORT_THRESHOLD 20
#define MAX_TRACK_IPS 256
#define MAX_PORTS_PER_IP NG_MAX_PORTS
#define DDOS_TIME_WINDOW_SEC 1
#define DDOS_PACKET_THRESHOLD 1000
#define SOURCE_IDLE_MS 60000ULL

struct port_scan_entry {
    __be32 src_ip;
    struct ng_port_window window;
    u64 last_seen_ms;
    int used;
};

struct ddos_entry {
    __be32 src_ip;
    struct ng_rate_window window;
    u64 last_seen_ms;
    int used;
};

int detector_init(void);
void detector_exit(void);
void detect_packet(const struct pkt_info *info);
extern atomic64_t g_portscan_count;
extern atomic64_t g_ddos_count;
extern atomic64_t g_source_capacity_misses;

#endif
