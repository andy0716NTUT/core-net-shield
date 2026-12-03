# 防禦能力矩陣

2026-12-03。程式存在、離線 PASS、Kernel 編譯 PASS 與實際封鎖 PASS 分開。

| 能力 | 實際判定／容量／範圍 | 證據及限制 |
|---|---|---|
| IPv4 parsing | TCP/UDP/ICMP，最多讀取 80 bytes header prefix；完整邏輯長度另檢查 | 共用 decoder 的 100 邊界案例與 20,000 次離線 mutation，ASan/UBSan PASS；skb adapter runtime DEFERRED |
| 多目的埠活動 | 同來源 TCP/UDP 共用埠集合，10 秒固定窗內 20 個不同目的埠，每窗最多一個警報；64 埠上限 | 共用 window 邏輯測試 PASS、模組編譯 PASS；正常多連線／NAT 可能誤報，不能宣稱確認 port scan |
| 高封包數訊號 | 同來源、支援協定合計，1 秒固定窗達 1000 封包即警報；每窗一次 | 慢速累積不跨窗、精確邊界及溢位飽和測試 PASS；不是分散來源 DDoS 判定，未量真實 PPS／誤判率 |
| 來源狀態 | 每偵測器 256 槽，閒置 60 秒可在新來源查找時重用；滿表有 misses counter | 實作及編譯 PASS；多 CPU/滿表實機測試 DEFERRED，未做 hash lookup |
| 事件傳遞 | 靜態 FIFO 128 筆、每筆最多 511 bytes，由 worker 寫檔 | FIFO、wrap、滿佇列、長度測試 PASS；並發 worker／檔案故障／卸載驗收 DEFERRED；queue full 及 write error 可造成事件遺失 |
| 規則封鎖 | 既有腳本依警報更新 IPv4 INPUT DROP、1800 秒暫時期限、累積 5 次永久狀態 | Legacy 實作存在，交易／所有權未完成；本輪不啟用 cron，不宣稱規則或實際阻擋 PASS |
| 手動 CLI／proc | 現有 shell CLI 及 proc mirror、偵測與事件 counters | proc 編譯 PASS；不是實際防火牆權威狀態，未完成安全操作驗收 |
| IPv6／核心直接 DROP／應用層偵測 | 未實作 | UNSUPPORTED |

所有閾值仍為程式常數，未實作可配置策略、管理來源白名單、detect-only
政策服務或可用的交易式回退；在這些完成前不部署自動封鎖。
Kernel hook 本身永遠 NF_ACCEPT。低負載正常 TCP pilot 是 NetGuard 未啟用
基線，不是模組偵測或阻擋證據。
