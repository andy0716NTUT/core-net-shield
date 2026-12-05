# V2 唯讀管理 Runbook

2026-12-05。本文件只涵蓋目前可驗證的本機 SQLite policy state 查詢；它不是
live firewall、Kernel module、封包阻擋、服務健康或 Dashboard 驗收文件。

## 適用範圍與停止條件

只使用 V2 CLI 的 `status` 子命令。它以 SQLite read-only URI 開啟既有
`policy.sqlite3`，不初始化資料庫、不建立 lock、不修補 schema，亦不呼叫
iptables。下列任一情況都應停止並保留錯誤輸出，而不是改檔案來讓狀態可讀：

- state 未初始化（`NOT_INITIALIZED`）；
- state directory、任何既有父目錄或 database 是 symbolic link；
- state path 不是 directory，或 database 不是一般檔；
- state 的 user tables、欄位或順序不等於完整 V2 schema；
- persisted policy fingerprint/mode 與指定 config 不符；
- SQLite 無法 read-only 開啟或查詢。

這些結果是 migration／完整性審核訊號，不是刪除 table、重建 DB、套用規則或
啟用 cron 的授權。對 legacy 或 partial state 的備份、盤點與決策依
[`policy-state-migration.md`](policy-state-migration.md)；目前沒有 state converter。

## 安全查詢

在專案根目錄，以一般帳號執行。範例 state directory 位於已忽略的
`.netguard-local/`，避免把 operator state 或輸出提交至 Git：

```powershell
python tools/netguard_policy.py --config config/policy.example.json --state-dir .netguard-local/policy-demo status
```

Linux 使用相同參數並以 `python3` 取代 `python`。示範 config 是
`detect_only`，其 `192.0.2.10/32` 管理來源只屬保留測試網段，絕不可複製成真實
管理設定。若需要可重現的合成資料範例，依序執行下列命令；第一行會建立 local
demo state，但不操作 firewall：

```powershell
python tools/netguard_policy.py --config config/policy.example.json --state-dir .netguard-local/policy-demo ingest --alerts tests/fixtures/policy-events.jsonl
python tools/netguard_policy.py --config config/policy.example.json --state-dir .netguard-local/policy-demo status
```

不要把 `--apply` 加到上述查詢。`status` 本身不接受也不需要它；live enforcement
仍受 deployment、trusted-signing、real iptables compatibility 及 rollback 驗收阻擋。

## 如何閱讀輸出

成功輸出會帶有 `COMPLETE_V2_SCHEMA_MATCHES_CONFIG` 與
`READ_ONLY_STATE_NOT_LIVE_FIREWALL`。前者只表示完整已知 schema 的 persistent
policy/mode 與本次 config 一致；後者是不可省略的限制：結果不是目前 iptables
snapshot，也不能證明 kernel 偵測、規則生效、封包 drop 或遠端來源無法連線。

| 欄位 | 可信含義 | 不可推論 |
|---|---|---|
| `event_count` | 此 SQLite ledger 中的唯一事件筆數 | 攻擊總數或已阻擋封包數 |
| `bans[].desired` | policy state 希望的 rule 狀態 | rule 已寫入 firewall |
| `bans[].applied` / `status` | 最後一次 engine 記錄的 own-rule 確認狀態 | 現在仍存在，或其他 firewall 未放行 |
| `cursors` | alert stream 的 durable checkpoint | kernel producer 正在運作或沒有 rotation loss |
| `audit_count` / `audit_retention` | retained audit window 與已摘要的 prune 歷史 | 完整永久 audit archive |

即使資料列宣稱 `active` 或 `applied=1`，仍只能說明 policy engine 曾記錄已確認的
NetGuard-owned rule。真實 rule presence、INPUT ordering、管理 SSH path 與 actual
blocking 必須在已授權的 isolated real-adapter test 中個別驗證。

## 回應與交接

`status` exit code 0 才是可讀的 matching V2 state。exit code 2 表示 trust/schema/config
refusal 或 I/O error；保留原始 state、config SHA-256 與 command output，在工程記錄中
標為 local state inspection failure。它不是可以自動 repair 的 incident。`status` 不會
取得 policy mutation lock，因此它也不應被當作某個 policy process 的存活探針。

若操作人員需要目前 host 的 firewall 真相，請不要以本文件的 output 代替它。維持
live rollout DEFERRED，直到隔離環境的 real iptables-nft/legacy compatibility、路徑
權限、管理連線 guards 與 rollback 都有獨立 evidence。
