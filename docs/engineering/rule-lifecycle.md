# V2 規則生命週期與離線驗收

2026-12-09 更新：本地 VMware 新 no-egress namespace 已取得 real iptables-nft
A–D lifecycle PASS；範圍及證據見 [local-vm-staging.md](local-vm-staging.md)。下列
「只有 mock／未套用真實規則」是早期階段範圍；本次仍未修改 VM host firewall，
未測封包行為或 Kernel runtime，亦未啟用 live rollout／cron。rollback 實際保留
guarded chain **及 INPUT entry**，只移除 owned DROP。後續另行授權的封閉 Stage E
已在 nft／legacy PASS；新增 explicit `detach --confirm`／`uninstall --confirm`，皆須
enforce + --apply、既有 live ownership/state guards 與成功 rollback/reconcile。前者只移除
自有 entry，後者再刪 verified owned chain；不 flush、不刪外來 rule。active DROP／
foreign chain reference／query 或刪除失敗會停止。marker 已刪而 chain 刪除失敗時，
重試拒絕未標記 chain，必須人工核對。這是隔離證據，不授權 host rollout。

2026-12-03。實作：`netguard/policy.py`、`netguard/firewall.py`、
`tools/netguard_policy.py`。四個 shell 入口統一委派這套 engine，不再自行改
flat files、直接刪 INPUT DROP 或宣告未確認的解封。

**本輪驗收範圍：SQLite、CLI／POSIX wrappers 與模擬 iptables command backend。
沒有在 VM 套用真實規則，沒有實際封包阻擋 PASS。**

## 狀態與交易邊界

```mermaid
flowchart LR
  A[完整警報行與穩定 event_id] --> B[驗證輸入與管理來源保護]
  B --> C[SQLite transaction: event ledger + desired ban + cursor + audit]
  C --> D[durable pending_add / pending_delete]
  D --> E[只操作專用 NETGUARD_V2 與明確 tags]
  E --> F{查詢成功並確認規則狀態?}
  F -- yes --> G[active / inactive: own rule last verified]
  F -- no --> D
```

處理位置可在規則生效前推進，**前提是事件、意圖與 cursor 在同一 durable SQL
transaction 提交**。失敗後 pending action 仍在，不會像舊腳本只移動 offset
卻遺失工作。外部防火牆不是 SQLite 交易的一部分；在 external effect 與 DB
確認之間 crash，重啟由實際規則查詢接續，不靠重複計數事件來補救。

每個改狀態的 CLI 在建立 state directory 或 `policy.lock` 前先拒絕 caller-selected
state path 本身或任何既有 parent 的 symbolic link；既存 `policy.lock` 也必須是一般檔案，
不會將 FIFO、device、directory 或其他特殊 path 交給開檔／locking。之後才取得同一 `policy.lock`（OS lock），重疊程序回報
SKIPPED_ACTIVE_POLICY_PROCESS，exit 3，不排隊。SQLite synchronous=FULL、
DELETE journal；資料庫限制 8192 pages（新 DB 預設約 32 MiB），來源列 admission
上限 1024、每批最多 256 KiB、每行最多 8192 bytes。到限／SQL 失敗明確失敗，
保留 cursor／去重歷史，不靜默丟資料。journal／檔案系統的額外成本另算。
其中 SQLite 回傳 `database or disk is full` 時，engine 回報明確 capacity error；
觸發該限制的 event transaction rollback，既有 committed event ledger 仍可重啟去重。
此項以小型實際 SQLite page quota 的離線故障注入驗證，不代表 real filesystem-full
或 live firewall quota recovery。

對新的 detect-only state directory，CLI 會先設定 `umask 077` 才執行 `mkdir`，使
directory、lock 與 SQLite state 不會因呼叫端預設 umask 過寬而建立為 group/world-readable。
既有 state 不會被此路徑 chmod 或修補；POSIX mode-bit 行為目前只有離線 regression，
不是 live path-permission、adapter 或 rollout acceptance。

audit 另採有界保留（4096 筆）。超過上限時只會在同一 SQLite transaction
移除最舊 audit rows，並累加 `audit_pruned_count` 與鏈式 SHA-256
`audit_pruned_hash`；event ledger、cursor、ban desired/applied state 絕不因 quota
自動移除。這只能降低 audit 對有限 SQLite 配額的競爭，不能把 event-ledger
已滿偽裝成已恢復；後者仍須明確失敗及人工資料保留決策。

event ledger 唯一鍵確保同 ID 同 payload 只計一次，不同 payload 的 ID collision
使整批 rollback，供人工檢查。新 Kernel 警報使用每次模組載入的 UUID＋64-bit
序號；讀取者也接受 structured JSONL 的明確 event_id。Kernel 新格式編譯 PASS，
producer runtime 仍待簽章後驗收，不能當作已收到 live event。

舊警報沒有 event_id 時，以 stream generation + byte position 兼容；不能推論
跨 inode 複製的舊行就是重複事件。偵測 rename／縮短／prefix 改變會建立新
generation 並記錄 GAP_POSSIBLE；尚未 drain 的舊 inode 尾端可能遺失。若輪替
程式保留舊檔，呼叫端可明確傳入 `ingest --drain-from <rotated-file>`：engine 只在
該檔 inode 精確等於持久 cursor 的前一 inode 時，先在同一 SQLite transaction
排空已 checkpoint 後的完整尾端、再處理新 stream，並記錄 DRAINED_OLD_INODE。
inode 不符、尾端超過 256 KiB 或最後一行不完整會拒絕，cursor 不前進；不猜測
`*.1` 檔名、不自動掃描目錄。這降低已保留 inode 的 rename rotation gap，並不涵蓋
copytruncate、被覆寫的舊檔、超限尾端或 crash 前未保留 rotated path。
copytruncate 同前綴且尺寸未縮小的改寫／讀取中變更不保證全部辨識。
不宣稱 rotation event loss=0。最後一行未完成不推進，超長未結束行停止檢查。

## 規則所有權與管理連線

- 使用 `NETGUARD_V2`，terminal `netguard-v2:owner` RETURN marker。
- 先放 protected source RETURN、所有設定 SSH TCP ports 的 RETURN，再放
  tagged source DROP。只新增帶 `netguard-v2:entry` 的 INPUT jump。
- 讀完整 snapshot；查詢錯誤不當作不存在。不接受無 marker、外來 rule、
  重複 entry、guard 排在 DROP 後方等情況，不接管／清空他人 chain。
- 新增／刪除均 idempotent 並重新查詢。刪除失敗保留 pending_delete 與最後
  applied 狀態，不偽報 inactive。若一個規則已加入但回覆 timeout，重試不重複加入。
- `unban`／`rollback` 只處理帶本專案 tags 的 DROP，包含失去 DB tracking 的
  orphan；未知外部 INPUT DROP 即使 IP 相同也不刪。rollback 留下 guarded
  empty chain 與 tagged INPUT entry，不是全機 flush 或完整 detach/uninstall。
- 部分初始化若只建立 chain、marker 尚未加入就失敗，會停止並要求人工核對，
  不猜測該未標記 chain 是否屬於 NetGuard。這是可見阻塞，不是自動恢復 PASS。

`active/applied=1` 是**最後查詢確認 own rule 存在**；`inactive/applied=0` 是
own rule 不存在，不能推論來源一定可通過其他防火牆。`status` 是唯讀 DB snapshot，
不冒充即時 firewall 狀態。它先驗證完整 V2 table/column schema 及持久 policy
fingerprint/mode 與指定 config 一致；lookalike、partial 或不同 policy state 拒絕而不
修補或初始化。即使顯示 `COMPLETE_V2_SCHEMA_MATCHES_CONFIG`，仍只代表 local SQLite
state，不代表 firewall 或 blocking；`verified_sources` 包含無需變更但確認成功的來源，
不能當成新增規則數、packet drop count 或防禦成功數。

## 設定與最小權限

預設 detect_only；高流量訊號預設只觀察，`enforce_reasons` 明確指定才產生 ban
意圖。`count` 是符合選定 policy reason 的歷史事件數，不是攻擊／阻擋次數。
永久封鎖預設關閉（permanent_after=null），只能明確設定。暫時 expiry 為 Unix
wall clock，跨重啟可讀；時鐘大幅跳動的 expiry 可靠性仍待專項測試，不能用
它報告 monotonic 延遲。每個 accepted event 只取一次 wall-clock 值，同時寫入
event ledger 與計算 temporary expiry，避免單一 transaction 內恰遇回撥而得到
早於該 event 的期限；這不是跨重啟、長時間 NTP/手動校時或 live enforcement 的
clock-jump acceptance。後續 enforcement event 若 clock 值較早，會保留既有 expiry
與新候選值的較晚者，不能因回撥縮短已提交的 temporary ban。規則操作 audit 成本用
同主機 monotonic_ns。

Live 必須同時 `mode=enforce`、`--apply`、Linux root、受控 root-owned code
與所有父目錄、owner-only config/state，拒絕 symlink、unsafe writable path。
若 SSH_CONNECTION 保留，必須保護目前 source 及 server port；另固定要求
ssh_ports 包含 22。設定每個實際使用的管理 port/source，勿依賴 sudo 保留
SSH_CONNECTION。管理來源必須顯式列出；範例 CIDR 是保留測試位址，不能當真實配置。
live alert input 也須受 root 路徑保護，且 ingest 與 `--drain-from` 都只接受一般檔案：
caller-selected path 本身或任何 ancestor directory 的 symbolic link、目錄、device 或
其他特殊檔在讀取前拒絕，拒絕不建立或推進 cursor。
開啟後會再次以 descriptor 檢查檔案類型及與 pre-open device/inode 相同，替換成另一
一般檔亦 fail closed；這是離線 input-boundary control，並非
live alert pipeline acceptance。全專案 rollback 另需 `--confirm`。

策略設定檔同樣是決定 durable state 與（僅在明確 `--apply` 時）rule intent 的輸入：
CLI 只會讀取呼叫者直接指定、且任何 ancestor directory 都不是 symbolic link 的 regular、
non-symlink file，並在開啟後再次以
descriptor 驗證檔案類型與 pre-open device/inode 身分。目錄、FIFO、device、symbolic
link 與 check/open 間替換一律在任何 state
directory、lock 或 SQLite mutation 前拒絕。此項只有離線 regression，不能替代
live configuration ownership、deployment 或 rollout acceptance。

同一 pre-open 原則也適用於既存 `policy.sqlite3`：symlink、directory、device 或其他
非一般檔一律拒絕，不能交由 SQLite 作平台相依的開檔／錯誤處理。不存在的 database
仍可建立全新 V2 state；既存 state 先通過一般檔與 schema/fingerprint boundary，才可能
被使用。`Engine` 亦逐層拒絕 caller-selected database path 的 symbolic-link parent，
避免直接 engine usage 以 `linked-parent/policy.sqlite3` 導向另一份 state。此項僅有
離線 SQLite/mock-firewall regression，不是 filesystem permission、real adapter 或 live
rollout acceptance。

policy fingerprint 綁 DB；mode／策略變更需 reviewed migration，沒有隱藏自動
migration。若指定的 SQLite 檔已含未知、legacy 或不完整 V2 table schema，engine 在
建立 V2 tables 前就拒絕，且不變更該檔；這避免誤把舊 state 變成部分 V2 schema。
舊 violations.db／block.log／offset 及未標記 INPUT rules **不自動匯入或刪除**。
人工審核的備份、盤點、決策與 rollback 邊界見
`docs/engineering/policy-state-migration.md`；目前唯一受支援的遷移結果是從保留的
舊證據另起全新 V2 detect-only state，不含 legacy event／rule 的推定移轉。
沒有 live installer／cron rollout；目前不要在 VM 啟用 apply。

## 可重現的安全操作（全部合成資料，沒有防火牆操作）

Windows 在專案根目錄：

```powershell
python tools/netguard_policy.py --config config/policy.example.json --state-dir .netguard-local/policy-demo ingest --alerts tests/fixtures/policy-events.jsonl
python tools/netguard_policy.py --config config/policy.example.json --state-dir .netguard-local/policy-demo status
python tools/run_policy_checks.py
```

Linux 一般帳號可用相同命令，將 python 改為 python3。四行 fixture 有三個唯一
事件（含一個 duplicate），一個管理來源受保護；兩個 observed source rows，
所有 desired/applied 都為 0。重跑 ingest 不增計舊事件。

Shell compatibility 使用 NETGUARD_CONFIG、NETGUARD_STATE_DIR；未設定時
指向尚需受控安裝的 /etc/netguard 與 /var/lib/netguard，缺設定會明確失敗。
`netguardctl` 舊 reset-logs/install-cron/load/ban 等命令已退休並拒絕副作用，
新的 `--help` 列出支援介面。沒有假裝保留舊操作相容性；完整產品 CLI 尚在 N7。

## 故障驗收

本輪測試包含 SQL batch 中斷、同事件重送／collision、cursor 原子性、規則
新增／刪除／查詢失敗、未知結果 timeout、重新啟動後 rule 消失、真正子程序
os._exit 在模擬 external effect 後終止、expiry、orphan rollback、管理來源、
外部規則保留、unsafe chain、DB 損壞、部分行、rotation、OS 程序鎖與 wrapper。
真正 crash case 的 external effect 是檔案模擬，**不是 live iptables**。

後續仍需：無出口隔離環境的真實 iptables-nft/legacy rendering 與操作驗證、
部署路徑權限、策略 migration、資料保留／quota、rotation drain 與 live
管理連線／回退驗收。不因 mock PASS 啟用 Azure 自動封鎖。
