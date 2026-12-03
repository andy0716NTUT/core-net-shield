/* Bounded ingress queue; all filesystem I/O runs in process context. */
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/timekeeping.h>
#include <linux/rtc.h>
#include <linux/inet.h>
#include <linux/string.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>
#include <linux/atomic.h>
#include <linux/uuid.h>

#include "logger.h"
#include "event_queue.h"

static struct ng_event_queue events;
static DEFINE_SPINLOCK(event_lock);
static struct workqueue_struct *event_wq;
static atomic64_t queued = ATOMIC64_INIT(0);
static atomic64_t dropped = ATOMIC64_INIT(0);
static atomic64_t written = ATOMIC64_INIT(0);
static atomic64_t write_errors = ATOMIC64_INIT(0);
static atomic64_t sequence = ATOMIC64_INIT(0);
static uuid_t event_namespace;

static void write_pending(struct work_struct *work);
static DECLARE_WORK(event_work, write_pending);

static int write_alert(const char *msg, unsigned int length)
{
    struct file *fp;
    loff_t pos = 0;
    ssize_t ret;

    fp = filp_open(ALERT_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (IS_ERR(fp))
        return PTR_ERR(fp);
    ret = kernel_write(fp, msg, length, &pos);
    filp_close(fp, NULL);
    return ret == length ? 0 : (ret < 0 ? (int)ret : -EIO);
}

static void write_pending(struct work_struct *work)
{
    char line[NG_EVENT_LINE];
    unsigned long flags;
    unsigned int batch;
    int length;

    for (batch = 0; batch < NG_EVENT_CAPACITY; batch++) {
        spin_lock_irqsave(&event_lock, flags);
        length = ng_event_pop(&events, line);
        spin_unlock_irqrestore(&event_lock, flags);
        if (length < 0)
            return;
        if (write_alert(line, length)) {
            atomic64_inc(&write_errors);
            pr_warn_ratelimited("net_guard: event write failed; inspect /proc/net_guard counters\n");
        } else {
            atomic64_inc(&written);
        }
    }
    /* A bounded batch yields the worker. Requeue of the same work item on the
     * same ordered queue is non-reentrant, including racing producers. */
    queue_work(event_wq, &event_work);
}

int log_alert(const char *msg)
{
    unsigned long flags;
    size_t length;
    int ret;

    if (!msg || !event_wq)
        return -EINVAL;
    length = strnlen(msg, NG_EVENT_LINE);
    if (!length || length >= NG_EVENT_LINE)
        return -EINVAL;
    spin_lock_irqsave(&event_lock, flags);
    ret = ng_event_push(&events, msg, length);
    spin_unlock_irqrestore(&event_lock, flags);
    if (ret < 0) {
        atomic64_inc(&dropped);
        return -ENOSPC;
    }
    atomic64_inc(&queued);
    queue_work(event_wq, &event_work);
    return 0;
}

static void timestamp(char *buf, size_t len)
{
    struct timespec64 ts;
    struct tm value;
    ktime_get_real_ts64(&ts);
    time64_to_tm(ts.tv_sec, 0, &value);
    snprintf(buf, len, "[%04ld-%02d-%02d %02d:%02d:%02d]",
             value.tm_year + 1900, value.tm_mon + 1, value.tm_mday,
             value.tm_hour, value.tm_min, value.tm_sec);
}

void log_port_scan(__be32 src_ip, const __u16 *ports, int port_count)
{
    char ts[32], list[256] = "", line[NG_EVENT_LINE];
    int i, offset = 0;

    timestamp(ts, sizeof(ts));
    for (i = 0; i < port_count && offset < (int)sizeof(list) - 8; i++)
        offset += scnprintf(list + offset, sizeof(list) - offset, "%u%s",
                            ports[i], i < port_count - 1 ? "," : "");
    snprintf(line, sizeof(line), "%s [ALERT] PORT SCAN src=%pI4 port_count=%d ports=%s event_id=%pUb:%lld\n",
             ts, &src_ip, port_count, list, &event_namespace, atomic64_inc_return(&sequence));
    log_alert(line);
}

void log_ddos(__be32 src_ip)
{
    char ts[32], line[NG_EVENT_LINE];
    timestamp(ts, sizeof(ts));
    snprintf(line, sizeof(line), "%s [ALERT] HIGH TRAFFIC src=%pI4 event_id=%pUb:%lld\n",
             ts, &src_ip, &event_namespace, atomic64_inc_return(&sequence));
    log_alert(line);
}

void logger_get_stats(struct logger_stats *stats)
{
    unsigned long flags;
    spin_lock_irqsave(&event_lock, flags);
    stats->queue_depth = events.count;
    spin_unlock_irqrestore(&event_lock, flags);
    stats->queued = atomic64_read(&queued);
    stats->dropped = atomic64_read(&dropped);
    stats->written = atomic64_read(&written);
    stats->write_errors = atomic64_read(&write_errors);
}

int logger_init(void)
{
    struct file *fp;
    fp = filp_open(ALERT_LOG_PATH, O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW, 0600);
    if (IS_ERR(fp))
        return PTR_ERR(fp);
    filp_close(fp, NULL);
    memset(&events, 0, sizeof(events));
    /* A fresh namespace per module load plus a monotonic sequence gives the
     * userspace ledger a stable event ID across retries and log rotation. */
    generate_random_uuid(event_namespace.b);
    atomic64_set(&sequence, 0);
    event_wq = alloc_ordered_workqueue("netguard_events", WQ_MEM_RECLAIM);
    return event_wq ? 0 : -ENOMEM;
}

void logger_exit(void)
{
    /* main.c unregisters the hook before this call: no racing producers. */
    if (event_wq) {
        drain_workqueue(event_wq);
        destroy_workqueue(event_wq);
        event_wq = NULL;
    }
}
