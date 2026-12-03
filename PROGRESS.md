# NetGuard 工程進度

更新：2026-12-03，Asia/Taipei。**ACTIVE，尚未完成 Engineering Baseline V2。**
目前為 N1 環境／建置 PASS、載入 BLOCKED；N2 正常 off pilot、N3/N6 修補部分完成。
最新結構化狀態、精確更新時間與 evidence index：`engineering_state.json`。

## 本輪已完成

- 從 `origin/codex/progress-2026-11-29`（c69e78f）接續到
  `codex/netguard-engineering-v2`，保留原始 source d83a4c4 與 N0。
- 保存完整 V2 授權計畫的公開去識別版本；原 V1 另存 archive。
- 官方 `netguard-autonomous-development` 每五小時排程已 create/view/readback。
  程序鎖實測競爭跳過及死亡釋放；未使用 Bridge、未改 IDS_APPAD。
- 兩台 VM 的 ED25519 **公用** Host Key 已由登入的 Azure Portal Run Command
  取得並核對；追加 known_hosts 後 strict OpenSSH 成功。私鑰只交給 OpenSSH。
- VM01 補齊 GCC13/Make、兩台建使用者 workspace；初始化前後預檢與 VM01
  apply 重跑 PASS。未改 NSG、sudoers、Kernel、Secure Boot，未啟動 cron/service。
- 原始模組與最終 2.0.0-dev 均在 Azure `7.0.0-1020-azure` 精確 Headers 上
  以一般帳號、單工作、W=1 編譯 PASS。source tar 雜湊與 .ko 證據保留。
- 修補 IPv4/transport 邊界、fragments、PRE_ROUTING transport offset 假設。
- rate 先過期重置後計入目前封包；port/rate 每窗一次警報；來源槽 lazy reuse、
  capacity misses 與 64-bit 計數器。仍是啟發式，未宣稱攻擊辨識正確率。
- 警報在鎖內複製共享資料；核心 ingress 只入 128 筆 FIFO，檔案 I/O 移至
  ordered worker；暴露 queued/written/dropped/write_errors/depth。
- 退休帶密碼 argv／遠端清 log/db 的 Windows harness，改為固定 aliases、
  strict keys、timeout、唯讀 inventory；敏感 evidence 永不提交。
- Windows Python 回歸 PASS；WSL Python、三個共用 C helper 的 ASan/UBSan
  及初始化預檢 PASS。100 decoder 邊界案例、20,000 次有界離線 mutation。
- 正常跨區 TCP/SSH pilot 雙向各 5/5，connect 平均約 101–102 ms，只有
  NetGuard off 狀態，不能代替防禦或啟用成本驗收。

## 證據

- 原始建置：`results/processed/20261203T135424Z-d7658a756960/summary.json`
- 最終建置：`results/processed/20261203T141337Z-bd851514de1e/summary.json`
- 最終 Linux 離線：`results/processed/20261203T140922Z-58b4cc7eecbf/summary.json`
- 最終 Windows：`results/processed/20261203T140911Z-697613411e58/summary.json`
- 其餘環境、初始化與 pilot 見 state evidence index／benchmark-results。
- `.netguard-local/` 保留 raw、失敗 run 與管理資料；Git 只含公開摘要及 hashes。

## 阻塞與下一步

1. **優先獨立工作**：規則 add/delete failure、重複事件、offset checkpoint、
   重啟／crash recovery 的離線 mock；實作共享序列化、交易狀態、明確規則
   所有權、管理來源保護與專用 chain。Legacy 腳本尚有確認風險，不啟用 cron。
2. **BLOCKED**：兩台 Secure Boot enabled、integrity lockdown、sig_enforce=Y，
   未確認可用 trusted signing path；不載入未簽模組、不改安全政策。
3. **DEFERRED**：真實 skb/多 CPU/worker/卸載、實際偵測／規則／阻擋與 off/on
   性能比較；WSL 沒 matching headers，也不是已驗證無出口隔離拓樸。
4. 規則語義穩定後再做 profiling、唯讀 Dashboard、完整部署生命週期與書審報告。

只在新程式／失敗／證據改變時重跑相關測試；不要重做 N0 或重複這批有效 run。
取得鎖、讀進度、保留歷史、完成可用工作、檢查秘密與 diff 後再 commit/push。
排程未來觸發尚未觀察，需桌面與電腦運作；不承諾五小時後額度恢復。

工程程式與證據提交 `d9964315dad7c22be543af205d6e3dc944a8646f` 已 push 至專用分支。
其後 checkpoint 僅更新進度／鎖操作說明；最新 Git HEAD 由 `git log -1` 取得。
