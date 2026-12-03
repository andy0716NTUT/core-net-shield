#ifndef LOGGER_H
#define LOGGER_H

#include <linux/types.h>

struct logger_stats {
    u64 queued, dropped, written, write_errors;
    unsigned int queue_depth;
};
void logger_get_stats(struct logger_stats *stats);

/* alert.log 路徑（在 userspace 的實際路徑） */
#define ALERT_LOG_PATH  "/var/log/net_guard/alert.log"

/* ------------------------------------------------------------------ */
/* 公開介面                                                              */
/* ------------------------------------------------------------------ */

/* 初始化 Logger (建立 log 檔、開啟 file handle) */
int  logger_init(void);

/* 清理 Logger */
void logger_exit(void);

/* Enqueue only; filesystem I/O occurs later in the ordered worker.
 * Returns -ENOSPC on a full queue; queued does not mean durably written. */
int  log_alert(const char *msg);

/* 功能16: 寫入 Port Scan 事件 */
void log_port_scan(__be32 src_ip, const __u16 *ports, int port_count);

/* 功能17: 寫入 DDoS / 高流量事件 */
void log_ddos(__be32 src_ip);

#endif /* LOGGER_H */
