# 已知限制與未完成驗收

- **BLOCKED**：兩台 Azure VM 強制可信模組簽章，無可用可信 signing path。
  未載入 net_guard，沒有 Kernel runtime、實際偵測、實際封鎖、卸載驗收或
  NetGuard on/off 性能比較。不得停用 Secure Boot 或改信任政策來通過測試。
- **DEFERRED**：既有 WSL 沒有 matching Kernel Headers；可作離線 C/Python
  驗證，不是隔離網路環境。沒有封閉無出口拓樸，不做異常／高負載流量測試。
- **PARTIAL / OPEN runtime**：舊 shell 已由 SQLite engine 取代，transaction、
  去重、重試、專用 chain 與管理 guards 有離線／mock 證據；本地隔離 nft/legacy
  rendering、封閉 TCP 行為及 owned uninstall 已 PASS，host rollout、設定 migration、資料保留／quota
  到限復原。SQLite hard page quota 的 rollback／restart dedup 有離線證據，
  但不是自動資料回收、filesystem-full 或 live quota recovery。兩台仍未部署
  自動封鎖 cron，不由 mock 推論實際 blocking。
- **PARTIAL real adapter**：本地 no-egress namespace/veth pair 已驗證 nft/legacy
  lifecycle、三次普通 TCP 的 allow/drop/recovery、detach/uninstall；詳見 local-vm-staging。
  這不授權現有 Azure VM／WSL 或 host mutation，也不是 Kernel detection 或一般防護率。
  不以任何 flood、scan 或耗盡測試補足。uninstall 若中斷於 owner marker 刪除後，重試
  仍會拒絕 unmarked empty chain，須人工核對；沒有隱藏自動接管。
- **DEFERRED rollout**：受控 rollout 的准入、停止與 owned-only rollback preflight
  已文件化，但沒有達成其 adapter、module／event source、path identity、獨立復原與
  snapshot evidence；它不授權把 detect-only 提升為 enforce、安裝 cron/service 或修改
  現有 Azure VM firewall。
- 固定窗警報有窗邊界盲點；TCP/UDP 共用埠集合；來源 IP 不等於使用者；
  高封包數不等於攻擊。沒有誤判率、真實 detector recall 或阻擋率證據。
- Source table 仍為線性鎖內查找；256 slots/表；60 秒 lazy reuse。沒有
  profiling、吞吐量、CPU/RAM 成本或同條件優化數字，不能宣稱性能提升。
- Event queue 128 筆，有 dropped/write_errors counters；不是可靠傳輸；
  worker 無寫檔重試與持久 checkpoint，沒有 fsync。runtime workers、故障
  注入、併發 producer/unload 與 I/O 永久卡住情境未驗收。
- fragments 全部略過；無 IPv6、重組、checksum 或應用層偵測。NF_ACCEPT
  不代表封包通過後續防火牆；proc mirror 不代表 iptables 已生效。
- Kernel 編譯的 BTF 因缺少 vmlinux/pahole 被略過；模組 .ko 已建立，
  警告留存。這不代表動態核心分析或模組載入已成功。
- V2 CLI 及交易式規則 engine 已實作；`status` 只會在完整 V2 schema 與 requested
  config fingerprint/mode 一致、state root/既有 parent/database 都不經 symbolic link，且
  detect-only writer 會在建立 state directory 或 lock 前驗證此邊界，
  database 為一般檔時讀取 local SQLite，並明示非 live firewall；它不是
  dashboard、authenticated health service 或 packet-blocking evidence。舊高風險 shell
  命令部分退休，live installer、完整卸載、UI/Dashboard、最終書審報告尚未完成。
- TS1 官方機制／唯讀信任盤點及人工 SOP 完成，但 MokManager 的 Azure
  開機前控制台實際可操作性未驗證；不自動建立／匯入 signing key 或重開機。
- 舊無 event_id 的歷史 log 跨 inode replay 不能保證語意去重。若呼叫端保留並明確
  指定、且 inode 精確吻合前一 cursor，V2 可離線排空至多 256 KiB 的完整 rename tail；
  copytruncate、替換／未保留舊 inode、超限或未完成尾端仍不宣稱無遺失。新 Kernel
  ID 與 JSONL ledger 已有 parser 測試，producer runtime 仍待簽章後驗收。
- SQLite engine 現可拒絕未知或不完整 state schema 且不改寫它，但尚沒有 legacy
  schema converter 或 live migration acceptance。經人工審核的備份／盤點／rollback
  procedure 已記於 `docs/engineering/policy-state-migration.md`；它只允許保留舊證據後
  從新 detect-only V2 state 開始，不把 legacy state 或 untagged firewall rules 當作
  可自動匯入資料。
- 暫時 ban 的期限使用 Unix wall clock；每個 accepted event 會以同一次取樣寫入
  ledger timestamp 與 deadline，避免單一 transaction 內回撥造成立即過期，但跨重啟、
  長時間 NTP／手動校時下的 expiry 語意仍未驗收。後續 enforcement event 在回撥值下
  不會縮短既有 deadline（取既有與候選值的較晚者），但這不是 monotonic clock、
  clock-discipline 或 live expiry acceptance。
- alert ingest 只在離線回歸中驗證一般檔案與 symlink／目錄拒絕；FIFO、device 等
  特殊檔及 check/open 間的 device/inode 身分替換均 fail closed，未做 live
  producer/path-permission acceptance。
- policy configuration 只在離線回歸驗證 caller-selected regular non-symlink file、任何
  ancestor directory symbolic-link refusal、
  開啟後 descriptor type 與 pre-open device/inode identity refusal；目錄等特殊 config
  或 check/open 間替換在 state mutation 前 fail closed，
  但未做 live configuration ownership、deployment 或 rollout acceptance。
- existing `policy.sqlite3` 亦只在離線回歸驗證一般檔及 caller-selected parent-path
  symbolic-link pre-open refusal；directory、device 或其他特殊路徑會 fail closed，未驗證
  live filesystem-permission、adapter 或 rollout 行為。
- `policy.lock` 也僅以離線回歸驗證既存 symlink／非一般檔案（directory、FIFO、device）
  在開啟前 fail closed；此界線不是 live filesystem-permission、adapter、rollout 或
  cross-platform lock-semantics 驗收。
- 新 detect-only state directory 會在 `umask 077` 下建立，POSIX regression 驗證
  mode `0700`；Windows permission-bit case 正確 skip。這不是 existing-state repair、
  live filesystem-permission、adapter 或 rollout 驗收。
- 官方 Automation 已建立、讀回；未來實際觸發仍未觀察。需桌面與電腦
  運作，不保證額度恢復；鎖限制同一 Windows 工作區的有效開發者，不能
  當作跨機器／跨 Windows+WSL 的分散式鎖。
