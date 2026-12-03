/* Bounded source state with fixed-window, once-per-window heuristic alerts. */
#include <linux/kernel.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include "detector.h"
#include "logger.h"

atomic64_t g_portscan_count = ATOMIC64_INIT(0);
atomic64_t g_ddos_count = ATOMIC64_INIT(0);
atomic64_t g_source_capacity_misses = ATOMIC64_INIT(0);
static struct port_scan_entry ps_table[MAX_TRACK_IPS];
static struct ddos_entry ddos_table[MAX_TRACK_IPS];
static DEFINE_SPINLOCK(ps_lock);
static DEFINE_SPINLOCK(ddos_lock);

int detector_init(void)
{
    memset(ps_table, 0, sizeof(ps_table));
    memset(ddos_table, 0, sizeof(ddos_table));
    return 0;
}

void detector_exit(void) { }

static struct port_scan_entry *find_ps(__be32 ip, u64 now)
{
    int i, candidate = -1;
    for (i = 0; i < MAX_TRACK_IPS; i++) {
        if (ps_table[i].used && ps_table[i].src_ip == ip) {
            ps_table[i].last_seen_ms = now;
            return &ps_table[i];
        }
        if (candidate < 0 && (!ps_table[i].used ||
                ng_window_expired(now, ps_table[i].last_seen_ms, SOURCE_IDLE_MS)))
            candidate = i;
    }
    if (candidate < 0) {
        atomic64_inc(&g_source_capacity_misses);
        return NULL;
    }
    memset(&ps_table[candidate], 0, sizeof(ps_table[candidate]));
    ps_table[candidate].src_ip = ip;
    ps_table[candidate].used = 1;
    ps_table[candidate].last_seen_ms = now;
    ps_table[candidate].window.start_ms = now;
    return &ps_table[candidate];
}

static struct ddos_entry *find_rate(__be32 ip, u64 now)
{
    int i, candidate = -1;
    for (i = 0; i < MAX_TRACK_IPS; i++) {
        if (ddos_table[i].used && ddos_table[i].src_ip == ip) {
            ddos_table[i].last_seen_ms = now;
            return &ddos_table[i];
        }
        if (candidate < 0 && (!ddos_table[i].used ||
                ng_window_expired(now, ddos_table[i].last_seen_ms, SOURCE_IDLE_MS)))
            candidate = i;
    }
    if (candidate < 0) {
        atomic64_inc(&g_source_capacity_misses);
        return NULL;
    }
    memset(&ddos_table[candidate], 0, sizeof(ddos_table[candidate]));
    ddos_table[candidate].src_ip = ip;
    ddos_table[candidate].used = 1;
    ddos_table[candidate].last_seen_ms = now;
    ddos_table[candidate].window.start_ms = now;
    return &ddos_table[candidate];
}

void detect_packet(const struct pkt_info *info)
{
    unsigned long flags;
    u64 now;
    __u16 ports[MAX_PORTS_PER_IP];
    unsigned int port_count = 0;
    struct port_scan_entry *ps;
    struct ddos_entry *rate;
    int rate_alert = 0;

    if (info->protocol == IPPROTO_TCP || info->protocol == IPPROTO_UDP) {
        spin_lock_irqsave(&ps_lock, flags);
        /* Sample after locking: a delayed CPU must not move windows backward
         * after another CPU has already advanced this shared table. */
        now = ktime_get_ns() / NSEC_PER_MSEC;
        ps = find_ps(info->src_ip, now);
        if (ps && ng_observe_port(&ps->window, info->dst_port, now,
                        PORTSCAN_TIME_WINDOW_SEC * 1000, PORTSCAN_PORT_THRESHOLD)) {
            port_count = ps->window.count;
            /* Copy while locked: never expose mutable table storage to logger. */
            memcpy(ports, ps->window.ports, port_count * sizeof(ports[0]));
            atomic64_inc(&g_portscan_count);
        }
        spin_unlock_irqrestore(&ps_lock, flags);
        if (port_count)
            log_port_scan(info->src_ip, ports, port_count);
    }

    spin_lock_irqsave(&ddos_lock, flags);
    now = ktime_get_ns() / NSEC_PER_MSEC;
    rate = find_rate(info->src_ip, now);
    if (rate && ng_observe_rate(&rate->window, info->pkt_len, now,
                        DDOS_TIME_WINDOW_SEC * 1000, DDOS_PACKET_THRESHOLD)) {
        rate_alert = 1;
        atomic64_inc(&g_ddos_count);
    }
    spin_unlock_irqrestore(&ddos_lock, flags);
    if (rate_alert)
        log_ddos(info->src_ip);
}
