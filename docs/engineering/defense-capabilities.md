# 防禦能力矩陣

2026-12-03。程式存在、離線 PASS、Kernel 編譯 PASS 與實際封鎖 PASS 分開。

| 能力 | 實際判定／容量／範圍 | 證據及限制 |
|---|---|---|
| IPv4 parsing | TCP/UDP/ICMP，最多讀取 80 bytes header prefix；完整邏輯長度另檢查 | 共用 decoder 的 100 邊界案例與 20,000 次離線 mutation，ASan/UBSan PASS；skb adapter runtime DEFERRED |
| 多目的埠活動 | 同來源 TCP/UDP 共用埠集合，10 秒固定窗內 20 個不同目的埠，每窗最多一個警報；64 埠上限 | 共用 window 邏輯測試 PASS、模組編譯 PASS；正常多連線／NAT 可能誤報，不能宣稱確認 port scan |
| 高封包數訊號 | 同來源、支援協定合計，1 秒固定窗達 1000 封包即警報；每窗一次 | 慢速累積不跨窗、精確邊界及溢位飽和測試 PASS；不是分散來源 DDoS 判定，未量真實 PPS／誤判率 |
| 來源狀態 | 每偵測器 256 槽，閒置 60 秒可在新來源查找時重用；滿表有 misses counter | 實作及編譯 PASS；多 CPU/滿表實機測試 DEFERRED，未做 hash lookup |
| 事件傳遞 | 靜態 FIFO 128 筆、每筆最多 511 bytes，由 worker 寫檔 | FIFO、wrap、滿佇列、長度測試 PASS；並發 worker／檔案故障／卸載驗收 DEFERRED；queue full 及 write error 可造成事件遺失 |
| 規則封鎖 | 新 SQLite ledger/outbox + 專用 NETGUARD_V2；預設 detect_only、1800 秒暫時期限、永久預設關閉 | 去重、失敗重試、expiry、owned rollback、管理 guards 的離線／mock PASS；live iptables／blocking DEFERRED，不啟用 cron |
| 管理 CLI／proc | 統一 V2 CLI 查 DB snapshot、ingest/expire/reconcile/unban/rollback；proc 舊 mirror 明列 unverified | Windows CLI／Linux shell wrappers 離線驗證；status 不冒充 live firewall；舊高風險命令退休 |
| IPv6／核心直接 DROP／應用層偵測 | 未實作 | UNSUPPORTED |

Kernel 偵測閾值仍為程式常數。User-space 已有 reason/TTL/可選永久門檻、
protected CIDR、SSH guards 與 detect-only；policy fingerprint 綁定 DB，尚無
策略 migration／live installer。真實規則相容性與回退驗收前不部署自動封鎖。
Kernel hook 本身永遠 NF_ACCEPT。低負載正常 TCP pilot 是 NetGuard 未啟用
基線，不是模組偵測或阻擋證據。
