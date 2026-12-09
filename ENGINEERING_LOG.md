# NetGuard Engineering Log

## 2026-12-09：policy input ancestor-path identity

【本次目標】避免 caller-selected configuration、alert 或 rotation predecessor 透過
symbolic-link ancestor 靜默導向另一個 directory tree，即使 final file 本身不是 link。

【實際完成工作】shared regular-file opener 現在在 pre-open `lstat` 前檢查所有
caller-selected parent directory；任一 symbolic link 立即 fail closed。原有 final-component
symlink、non-regular file 與 opened-descriptor device/inode identity checks 保留，因此設定
拒絕仍發生於 state directory、lock 或 SQLite mutation 之前。

【測試與驗收證據】Windows immutable run `20261209T041716Z-92e58733ade5` PASS：72 tests、
8 platform skips；raw SHA-256 `6b7312c5ecf816839ef963dbca2df5b54af8cc6b8d60402ba895528ba8e6f87f`。
新增 configuration ancestor-link refusal/no-state-creation regression；Windows sandbox 沒有
directory symlink 建立權限，integration assertion 正確 skip。證據僅為 offline SQLite/
mock-firewall input-path hardening，不是 real iptables、runtime detection 或 actual blocking。

【未做／限制】沒有 Azure/SSH、module load、iptables/firewall、cron、service 或 rollout；
TS1 和 isolated real-adapter blockers 不變。

## 2026-12-09：policy input check/open 身分綁定

【本次目標】避免 config、alert source 或 rotation predecessor 在 pre-open regular-file
檢查後被替換，卻仍由後續 `open` 消費另一個一般檔。

【實際完成工作】新增共享 regular-file opener，保留 pre-open `lstat` 的 device/inode，
再要求 opened descriptor 的 `fstat` 為相同一般檔。config、alert 與 drain predecessor
皆使用它；config refusal 仍早於任何 state mutation，alert refusal 保留 event/cursor。

【測試與驗收證據】Windows immutable run `20261208T231934Z-3025a24176e0` PASS：71 tests、
7 platform skips；raw SHA-256 `c3a9123ee07d66d3c0a885e9c590b3d4a6be835985a4aa37c710a5edcb7c9679`。
替換 mock regressions 分別驗證 config 無 state creation、alert 無 event/cursor mutation。
證據僅為 offline SQLite/mock-firewall input identity，不是 real iptables、runtime detection
或 actual blocking。

【未做／限制】沒有 Azure/SSH、module load、iptables/firewall、cron、service 或 rollout；
TS1 和 isolated real-adapter blockers 不變。

## 2026-12-08：detect-only 新 state 目錄私有權限時序

【本次目標】避免 detect-only CLI 在呼叫端使用寬鬆 umask 時，先建立可讀取的持久
state directory，之後才限制 lock/database 的建立權限。

【實際完成工作】將 `umask 077` 移到 detect-only `mkdir` 之前，因此新 state directory
及其後 lock/database 均受同一私有遮罩保護；既有 state directory 不會被 chmod 或重寫，
live apply 的 root-owned path checks 未改變。新增 POSIX regression，在暫時 permissive
umask 下執行 reconcile，驗證新 state mode 為 `0700`。

【測試與驗收證據】Windows immutable run `20261208T131601Z-e22b50d488bc` PASS：67 tests，
61 PASS、6 platform skips；raw SHA-256
`4333eca2eed29ecb0ec43d036ecfef9c6543f08c5adf7f022617a88b4e9f6854`。POSIX mode-bit
assertion 在 Windows 正確 skip。證據僅涵蓋 offline SQLite/mock-firewall state-directory
creation，不是 real iptables、runtime detection 或 actual blocking。

【未做／限制】沒有 Azure/SSH、module load、iptables/firewall、cron、service 或 policy
rollout；TS1 和 isolated real-adapter blockers 不變。

## 2026-12-07：policy lock 特殊檔案 pre-open 拒絕

【本次目標】避免既存 `policy.lock` 為 directory、FIFO、device 或其他特殊檔時，
被交給 lock helper 的 `open`，造成平台相依行為或等待，且不得先開啟 SQLite state。

【實際完成工作】mutating policy CLI 現在在 symlink check 後以 `lstat` 要求既存 lock
為一般檔案；正常一般檔 lock 的 OS serialization 行為保持不變。新增 detect-only
regression，以 directory 當作 lock，確認明確 refusal、lock 未被改寫且不建立
`policy.sqlite3`。

【測試與驗收證據】Windows immutable run `20261207T124603Z-b1d7c61cce6f` PASS：66 tests，
60 PASS、5 platform skips；raw SHA-256
`f28150304d1842f716bf81e69d493b424131b0ef557edff2e217a503560e8736`。證據僅涵蓋 offline
SQLite/mock-firewall lock-path identity，不是 real iptables、runtime detection 或 actual
blocking。

【未做／限制】沒有 Azure/SSH、module load、iptables/firewall、cron、service 或 policy
rollout；TS1 和 isolated real-adapter blockers 不變。

【Git Commit】工程 commit `3892e44c9a740152079de69256a9a18be887e38d` 已在本機完成；
checkpoint 與 remote readback 將於本輪收尾保存。

## 2026-12-07：detect-only state path 在 lock 建立前拒絕

【本次目標】確保 detect-only CLI 不會在 `Engine` 的 database parent-path refusal 之前，
透過 symbolic-link ancestor 在另一份 state tree 建立 directory 或 `policy.lock`。

【實際完成工作】所有 mutating CLI command 現在在 `mkdir`、lock acquisition 和 SQLite
open 前共用 state-path identity validator。`linked-parent/state` 因此立即拒絕；existing
state 的 direct/ancestor link、database link/non-regular path 和 schema refusal 均未放寬。
新增 regression 建立 empty target parent，驗證 detect-only ingest refusal 後其中沒有 state
directory、lock 或 database。

【測試與驗收證據】Windows immutable run `20261207T074826Z-87d3a29cd49b` PASS：65 tests，
60 PASS、5 platform skips；raw SHA-256
`938fed938520a4543cab2b796b346b663feeb8ec49dfeae6334497a45e68686f`。證據僅涵蓋 offline
SQLite/mock-firewall state-path identity，不是 real iptables、runtime detection 或 actual
blocking。

【未做／限制】沒有 Azure/SSH、module load、iptables/firewall、cron、service 或 policy
rollout；TS1 和 isolated real-adapter blockers 不變。

【Git Commit】工程 commit `10eae683e274ff640af4abe09e460d37fadfb13d` 已 push 至
`origin/codex/netguard-engineering-v2`；checkpoint 與 remote readback 將於本輪收尾保存。

## 2026-12-07：policy database parent-path identity 拒絕

【本次目標】確保直接使用 policy `Engine` 的寫入路徑也不會經由 symbolic-link parent
靜默轉向另一個 operator 未選擇的 SQLite state。

【實際完成工作】SQLite connect/new-state bootstrap 之前，`Engine` 現在檢查 database
路徑的每一個 parent 並拒絕 symbolic link。這補上 CLI read-only state-path check 之外的
writer trust boundary；既有 database symlink、non-regular file 及 schema/fingerprint
refusal 均保留。回歸以既有 target database 為 sentinel，確認 parent-link refusal 不開啟
或改寫 target。（Windows sandbox 不允許建立目錄 link，該 OS-specific integration case
正確標為 platform skip。）

【測試與驗收證據】Windows immutable run `20261207T024700Z-0d7fe651b3ff` PASS：64 tests，
60 PASS、4 platform skips；raw SHA-256
`faaee214a43866c8507b55da79182f14714f8aa71bd8e398fe74eae341b9c07e`。這是 offline
SQLite/mock-firewall path identity evidence，不是 real iptables、runtime detection 或
packet blocking。

【未做／限制】沒有 Azure/SSH、module load、iptables/firewall、cron、service 或 policy
rollout；TS1 和 isolated real-adapter blockers 不變。

## 2026-12-07：SQLite policy database 非一般檔案 pre-open 拒絕

【本次目標】避免既存 policy database path 是 directory、device 或其他特殊檔時交由
SQLite 的平台相依開檔邏輯處理。

【實際完成工作】`Engine` 現在在任何 SQLite connect 前拒絕既存非一般 database；
symlink refusal 與不存在路徑的新 V2 database bootstrap 均未改變。回歸建立 directory
作為既存 database，確認 Engine 明確拒絕且該 directory 仍空、未被 SQLite 修改。

【測試與驗收證據】兩個新 Run ID `20261206T214825Z-77462ec3f3d3`、
`20261206T214849Z-79bf2ea4d672` 因測試的 attribute 與 backend lifecycle mistakes
而 FAIL，原始 evidence 均保留；修正只限測試後 replacement
`20261206T214901Z-15e8883813ae` PASS：63 tests，60 PASS、3 platform skips。
這是 offline SQLite/mock-firewall pre-open refusal evidence，不是 real iptables、
runtime detection 或 packet blocking。

【未做／限制】沒有 Azure/SSH、module load、iptables/firewall、cron、service 或
policy rollout；TS1 和 isolated real-adapter blockers 不變。

【Git Commit】工程 commit `74189c2437fdd63a06f3eebe5fbfc024b9a565e3`、checkpoint
`b06184033768f3c3ff8703d9918c86261ac6ca92` 已 push 至
`origin/codex/netguard-engineering-v2`；remote readback 與 checkpoint SHA 一致。

## 2026-12-07：alert／rotation-tail 一般檔案輸入邊界

【本次目標】讓 policy ingest 不會因目錄或特殊檔進入 OS 相依的開檔行為，並保證拒絕
輸入時 cursor 與 event ledger 保持不變。

【實際完成工作】`netguard/policy.py` 現在在開啟前以 `lstat`、開啟後以 descriptor
`fstat` 要求 alert source 與 `--drain-from` predecessor 都是一般檔案；symlink 與
same-path refusal、精確 predecessor inode 比對和 batch/partial-line 邊界均保留。
新增目錄 source 及目錄 predecessor regressions，確認拒絕不建立 cursor、不接收事件。

【驗收】Windows immutable offline run `20261206T164936Z-4033f82b479b` PASS：62 tests，
59 pass、3 platform skips；raw SHA-256
`e11bde90217d04da90f9e9da50bd60c83417c6517b820397c0239c471f7568f9`。這是
SQLite/mock-firewall 的檔案類型拒絕證據，並非 live alert source、real iptables、
runtime detection 或 packet blocking。

【未做／限制】沒有 Azure/SSH、module load、iptables/firewall、cron、service 或 policy
rollout；TS1 和 isolated real-adapter acceptance blockers 不變。

## 2026-12-06：受控 rollout 准入與回退 preflight

【本次目標】在缺少已驗證 no-egress 環境時，將未來 live rollout 的准入、停止與
回退證據邊界交接成可審核文件，不以離線/mock 結果擴張操作權限。

【實際完成工作】新增 `docs/engineering/controlled-rollout-preflight.md`，要求實際
adapter evidence、必要時獨立的 TS1/module evidence、host/path identity、管理與獨立
recovery、state/config identity、可保存 snapshot/audit，以及只操作 NetGuard owned
artifacts。它將 host key mismatch、SQLite refusal、query failure、snapshot drift、未知
INPUT rule、marker 缺失和管理異常列為停止條件；回退僅限 `netguard-v2:` tagged rule，
禁止全域 flush 或外來規則修改。README、deployment guide 與 limitations 已交叉連結。

【未做／限制】沒有已驗證 isolated topology，因此沒有執行 real adapter、Azure/SSH、
module loading、iptables、service/cron、policy mutation 或 packet test；本文件不構成
rollout readiness、runtime detection、live firewall 或 blocking PASS。

## 2026-12-06：以實作為準的威脅模型

【本次目標】補齊 N6 所需的可審核威脅模型，讓安全控制、受信任部署假設與未驗收的
runtime claim 有同一份明確邊界。

【實際完成工作】新增 `docs/engineering/threat-model.md`，覆蓋 ingress skb、alert/log、
policy config、SQLite state、iptables adapter、CLI/OS lock 及 SSH/module-signing。
README 與 security audit 已交叉連結。

【技術決策及理由】以現有 parser、policy engine 與 read-only status 的實際行為為準，
不是以候選 dashboard 或尚未配置的服務假設為準。將本機 root、可修改 config/DB/
firewall 的攻擊者列在信任模型外，避免把 SQLite controls 誤表述為 host compromise 防護。

【安全及可靠性改善】文件化 strict event validation、state path/schema/fingerprint refusal、
management guards、pending reconcile 與 owned-only rollback 的誠實邊界；DB/path/backend
identity 異常、SSH identity 不匹配或無隔離環境時均要求停止而不是自動修復或繞過。

【測試與驗收證據】本輪未改 source，依規定未重跑有效測試；沒有 Azure/SSH、module
loading、iptables、cron 或 policy mutation。新增文件不構成 runtime、real adapter 或
packet-blocking PASS。

【Git Commit】文件工程 commit `f1b2a1463f70890ae5dd1aca0571ac6cb6616377` 已 push 至
`origin/codex/netguard-engineering-v2`，並以 `git ls-remote` 讀回相同 SHA。

【下一步】只在授權且已驗證的 no-egress isolated environment 出現時，依 real-adapter
規格進行 read-only backend snapshot；否則繼續完成不擴張權限的 deployment/readonly 文件。

## 2026-12-05：隔離真實 iptables 驗證規格

【本次目標】在不把 mock acceptance 誤稱為 deployment 的前提下，定義 N4 真實
iptables adapter 驗證所需的環境閘門、測試分段、rollback 與 evidence boundary。

【實際完成工作】新增 `docs/engineering/isolated-iptables-validation.md`，要求 no-egress
隔離拓樸、獨立復原通道、backend snapshot 與 owner-controlled input/state。驗收分為
read-only compatibility、owned-chain lifecycle、management guards、單一 policy intent，
以及另行授權才可做的低速封閉 endpoint 行為；每段均需獨立 Run ID 與 before/after
snapshot hashes。

【技術決策及理由】真實 adapter、實際封包行為與 module runtime 是不同宣稱。先把
chain ownership、query/add/query/delete/query 與 rollback 限縮到 isolated environment，
避免把現有 Azure host、WSL 或一般管理 SSH 連線當成安全測試平面。

【安全及可靠性改善】文件明定禁止全域 flush、未知 INPUT rule 清理、NSG/security
changes、flood/scan/exhaustion，並在 backend mismatch、snapshot/query failure、guard
排序錯誤或管理連線異常時停止。rollback 只處理帶 NetGuard tags 的 own rules。

【測試與驗收證據】本輪未執行實驗、iptables、Azure/SSH、module loading、cron 或
policy mutation，因此沒有新增 runtime PASS；目前 real adapter 維持 DEFERRED。

【Git Commit】文件工程 commit `2c5323c9553a3c4c3aea5fc1319c3d980e376c7d` 已 push 至
`origin/codex/netguard-engineering-v2`，並以 `git ls-remote` 讀回相同 SHA。

【下一步】僅在操作者提供已驗證的 no-egress 隔離環境和額外授權時，依此規格從 A 段
read-only backend snapshot 開始；否則繼續離線與文件工作。

## 2026-12-05：唯讀 state ancestor-path identity 防護

【本次目標】補足 `status` 的 filesystem trust boundary，避免直接 state directory
不是 symbolic link 但其父目錄為 link 時，查詢仍被透明導向不在 operator 指定位置的 state。

【實際完成工作】新增 readonly path validator：檢查 state directory 與全部既有父路徑
均非 symbolic link，且 state root 為 directory、既有 `policy.sqlite3` 為一般檔；在
任何 SQLite open 前拒絕。新增 nested-parent link 及 non-directory path regression，兩者
都確認 target／輸入 bytes 未改變；Runbook 同步停止條件。

【技術決策及理由】僅檢查最後一層 `Path.is_symlink()` 無法辨識 `linked-parent/state`。
拒絕所有既有 ancestor traversal 能讓指定的本機 state location 成為明確邊界，並避免
SQLite 被交給 directory、device 等非一般 database path；此 read-only CLI 不具有修復或
遷移權限。

【系統架構改善】只改變 readonly `status` 的 pre-open identity validation；未變更 policy
schema、event ledger、firewall adapter、detect-only 預設或 mutation path。

【防禦能力改善】沒有新增偵測或實際封鎖。

【效能量測結果】無 PPS、latency、firewall 或 packet blocking 數據。

【安全及可靠性改善】ancestor link 或非目錄 state refusal 發生於 SQLite open、lock
建立、schema 修補與 iptables 介入前；測試明確保存 target DB/輸入檔 bytes。

【測試與驗收證據】不可覆寫 Windows run `20261205T103950Z-29782d4deb5c` PASS：58 tests，
55 PASS、3 platform skips；scope 為 offline SQLite/mock-firewall/readonly probe，不是
real iptables、runtime detection 或 packet blocking。

【Git Commit】工程 commit `91bf670f66ab871c45a9959f2ce3f833ed4ac193` 與文件 checkpoint
`963a1648b2c43b1c6d61557762fb23d55dbf1956` 已 push 至
`origin/codex/netguard-engineering-v2`；`git ls-remote` 讀回 checkpoint SHA 一致。

【已知問題及限制】real iptables adapter、deployment permissions、管理連線、rollback、
dashboard、runtime detection 與實際 blocking 仍未驗收；本修正不宣稱消除檔案系統
check/open 競爭或驗證 live installation ownership。

【下一步】維持 isolated real-iptables validation DEFERRED；繼續 deployment/read-only
management work，不因本唯讀 hardening 啟用 cron 或 enforcement。

## 2026-12-05：唯讀 state directory symbolic-link 拒絕

【本次目標】補足 `status` 唯讀 SQLite trust boundary，避免目錄 symbolic link 將指定
state path 導向未預期的 policy state。

【實際完成工作】`tools/netguard_policy.py` 現在在組合 `policy.sqlite3` 前拒絕
symbolic-link state directory；既有 database-link 拒絕仍保留。新增測試會建立有效的
目標 state、以 directory link 指向它、確認 CLI 回傳 refusal，且目標 SQLite bytes
完全不變。readonly runbook 同步列出 directory 與 database link 都是停止條件。

【技術決策及理由】read-only SQLite URI 只限制寫入，不能取代 path identity。若接受
directory link，operator 指定的 state location 可被透明重導；拒絕可保持 status 的
local-state 身分主張明確，且不把 inspection 變成 repair 或 migration 權限。

【系統架構改善】唯讀路徑與 mutation path 都拒絕 state-directory links。沒有變更
policy schema、event ledger、firewall adapter 或 detect-only 預設。

【防禦能力改善】沒有新增偵測或實際封鎖。

【效能量測結果】無 PPS、latency、firewall 或 packet blocking 數據。

【安全及可靠性改善】refusal 發生在任何 SQLite open、lock 建立或 iptables 介入前；
目標 DB byte-preservation regression 防止將 read-only status 誤解為安全的 link traversal。

【測試與驗收證據】不可覆寫 Windows run `20261205T053929Z-43b2968785a5` PASS：56 tests，
54 PASS、2 skips；scope 為 offline SQLite/mock-firewall/readonly probe，非 real
iptables、runtime detection 或 packet blocking。

【Git Commit】工程 commit `9abc00861c7d35c79a725101b46c2c5037859998`、checkpoint
`b3b18a8eab7edbacab8f0189899780bd19388527` 已 push 至
`origin/codex/netguard-engineering-v2`，`git ls-remote` 讀回 checkpoint SHA 一致。

【已知問題及限制】real iptables adapter、deployment permissions、管理連線、rollback、
dashboard、runtime detection 與實際 blocking 仍未驗收；此修正不驗證 symbolic links
以外的 host filesystem race 或 live installation ownership。

【下一步】維持 isolated real-iptables validation DEFERRED；繼續 deployment/read-only
management work，不因本唯讀 hardening 啟用 cron 或 enforcement。

## 2026-12-05：唯讀 policy state 管理交接

【本次目標】將已實作的 `status` trust boundary 轉成可交接、不可誤用為 live firewall
health 的操作流程。

【實際完成工作】新增 `docs/engineering/readonly-management.md`，說明一般帳號的
read-only `status` 操作、合成 fixture 範例、refusal stop conditions、exit codes 與每個
summary 欄位的信任範圍。README 與 deployment guide 加入連結。

【技術決策及理由】本機 policy state 與實際防火牆是不同真相來源。將 status 的
schema/fingerprint validation、`READ_ONLY_STATE_NOT_LIVE_FIREWALL` marker 及 refusal
處置集中記錄，可避免操作人員以 active/applied 或 event ledger 推定目前 drop。

【系統架構改善】沒有改變 runtime 或 policy engine；文件明確將管理面限制在 SQLite
read-only probe，並將 legacy/partial state 導向 reviewed migration procedure。

【防禦能力改善】沒有新增偵測或實際封鎖。

【效能量測結果】無 PPS、latency、firewall 或 packet blocking 數據。

【安全及可靠性改善】文件禁止 status failure 的自動 repair、DB 重建、rule apply 或
cron rollout；symlink、schema/config mismatch 與 I/O failure 均保留 evidence 後停止。

【測試與驗收證據】本輪無 source 或 test change，故沒有重跑有效回歸。可引用的 immutable
Windows read-only regression 為 `20261204T194101Z-16a09a46ea75`（54 PASS、1 POSIX skip）；
範圍仍是 SQLite/mock-firewall/readonly，而非 live firewall 或 runtime blocking。

【Git Commit】文件工程 commit `d1f68a41498e069c09685d6aef3558826e4d2c0b`、checkpoint
`cea30e73bfc591bd0c24118f5ea8de31ddc32aaa` 已 push 至
`origin/codex/netguard-engineering-v2`，`git ls-remote` 讀回 checkpoint SHA 一致。

【已知問題及限制】real iptables adapter、deployment permissions、管理連線與 rollback
尚未驗收；readonly status 不能取代 firewall snapshot 或 dashboard health。

【下一步】維持 isolated real-iptables validation DEFERRED；繼續有明確實作依據的
deployment/read-only management work，不因本 runbook 啟用 cron 或 enforcement。

## 2026-12-05：唯讀 policy state status 信任邊界

【本次目標】讓管理用 `status` 不會把同名不相容 schema 或其他 policy 的 SQLite
state 顯示為可採信 V2 摘要。

【實際完成工作】共用 schema validator 會檢查完整 V2 table set 及精確 column 順序；
writer 在任何 DDL 前、readonly status 在任何 summary query 前都使用它。status 也核對
持久 fingerprint/mode 與被指定 config，回報 schema/config mismatch 而不是嘗試 repair。
正常 summary 增列 audit retention 與 `COMPLETE_V2_SCHEMA_MATCHES_CONFIG`，並保留
`READ_ONLY_STATE_NOT_LIVE_FIREWALL` 邊界。

【技術決策及理由】table 名稱相同不足以證明 state schema 可安全理解；readonly
inspection 不能被當成 migration 或修復授權。資料庫 URI 維持 read-only，拒絕路徑不
初始化 schema、不寫 metadata、不操作 firewall。

【測試與驗收證據】不可覆寫 Windows run `20261204T194101Z-16a09a46ea75` PASS：55 tests，
54 PASS、1 POSIX skip。新增 malformed complete-name lookalike 的 byte preservation 及
config fingerprint mismatch refusal。這是 SQLite/mock-firewall/readonly evidence，不是
real iptables、runtime detection、live dashboard 或 packet blocking。

【Git 同步】工程 commit `21595d7df5ab9292c4d66d07c09d281ef03e53d` 與文件 checkpoint
`50c8203c08ff7971c2e9e65c8b7e5eb617c60f75` 已 push 至
`origin/codex/netguard-engineering-v2`；`git ls-remote` 讀回 checkpoint SHA 一致。

【已知問題及限制】完整 Web/dashboard、authenticated remote health、real adapter
validation、deployment permissions 與 controlled rollout 仍未完成；SQLite state 不能
取代防火牆 snapshot。

【下一步】維持 isolated real-iptables validation DEFERRED；繼續 deployment/read-only
management documentation，且不因本輪 status inspection 啟用 cron 或 enforcement。

## 2026-12-04：拒絕未審核的 SQLite state migration

【本次目標】確保選到舊 SQLite state path 時不會因 V2 engine 初始化而留下部分 schema 或變更舊證據。

【實際完成工作】Engine 在建立任何 V2 table 前檢視 SQLite user tables；空 DB 才 bootstrap，完整 V2
schema 才可開啟。含 legacy table、混合 table 或只有部分 V2 table 的既有 DB 會明確拒絕。新增
legacy `violations` state 與 partial V2 `meta` fault-injection tests，驗證拒絕後 table 集合及原 row 不變。

【技術決策及理由】未知 state 不是 migration 授權。fail closed 可避免看似安全的 config 啟動悄悄
建立 V2 tables，讓後續人工 migration 難以判定原始狀態；本輪不嘗試猜測或轉換 legacy schema。

【系統架構改善】SQLite state 的信任邊界從 policy fingerprint 延伸至 schema identity；完整 V2 state
仍維持原有 fingerprint mismatch refusal。

【防禦能力改善】沒有新增偵測或實際封鎖，detect_only／管理來源 guards 與 firewall adapter 未改變。

【效能量測結果】無 PPS、latency 或 packet blocking 數據。

【安全及可靠性改善】避免 legacy evidence 被隱式 schema mutation；Windows SQLite handles 在 test
verification 明確關閉，避免清理階段殘留 lock。沒有觸及真實 firewall 或 Azure 主機。

【測試與驗收證據】首次 run `20261204T094159Z-819e24a23afb` FAIL：測試端 readback connection
未關閉導致 Windows cleanup lock，證據保留。修正後不可覆寫 run `20261204T094225Z-20786d0e39a5` PASS：
53 tests，52 PASS、1 POSIX skip；僅 offline SQLite／mock firewall。

【Git Commit】工程 commit `d6ab0785e246ce5c6ee383aedc66f9ebe189e7b8` 已 push 至
`origin/codex/netguard-engineering-v2`，並以 `git ls-remote` 讀回相同 SHA；沒有 main push、
force push 或 merge。

【已知問題及限制】沒有 legacy schema converter 或 live migration；真人審核、備份／rollback procedure、
real iptables compatibility、runtime detection 與實際 blocking 仍未驗收。

【下一步】維持 real iptables isolated validation DEFERRED；繼續 deployment path／state migration planning
與 readonly management documentation，不將 mock evidence 當作 live rollout 依據。

## 2026-12-04：受驗證輪替 inode 尾端排空

【本次目標】降低 rename rotation 在前一 inode 保留且可驗證時的舊尾端遺失風險，不猜測或接管不明檔案。

【實際完成工作】`ingest --drain-from` 要求呼叫端明確提供 rotated predecessor。Engine 對比
device/inode 與 durable cursor 的前一 identity；相符才先讀取 checkpoint 後的完整舊尾端、再
處理新 stream，兩者的 ledger、audit 與新 cursor 同一 SQLite transaction。新增 successful drain
和 substituted inode refusal 測試。

【技術決策及理由】不自動 glob 或以輪替檔名判定所有權。symlink／同一路徑、inode 不符、檔案縮短、
超過 256 KiB 的尾端或未完成尾行都 fail closed，保持舊 cursor。這避免將錯誤舊檔的 legacy
byte-position ID 納入 state；structured event 仍由 event ledger 去重。

【系統架構改善】cursor identity 已從僅偵測 rotation，提升為可供 explicit predecessor 驗證及
bounded tail drain 的信任邊界；沒有改變 detect_only 預設或 firewall adapter。

【防禦能力改善】沒有新增偵測種類或實際封鎖；未提供 verified predecessor 時仍記錄 GAP_POSSIBLE，
不能報 rotation event loss=0。

【效能量測結果】無 PPS、latency 或 packet blocking 數據；256 KiB 是安全批次上限，不是效能測量。

【安全及可靠性改善】拒絕替換 inode 與 symlink；成功路徑／拒絕路徑均在離線測試。SQLite/mock evidence
不代表真實 iptables、copytruncate、filesystem 故障或 runtime logrotate integration acceptance。

【測試與驗收證據】不可覆寫 Windows run `20261204T043559Z-d465c222dd1e`：51 tests，50 PASS、
1 POSIX skip；公開摘要含 source hashes，raw evidence 保留本機。

【Git Commit】工程 commit `178246adf36ce23d4b555317f5e07a184636a0c3` 已 push，並以
`git ls-remote` 讀回相同 SHA；沒有 main push、force push 或 merge。

【已知問題及限制】只涵蓋保留且 explicit 指定的 rename predecessor；不會自動發現舊檔，也不涵蓋
copytruncate、未保留舊 inode、>256 KiB tail、未結束尾行或 live firewall/blocking。

【下一步】維持真實 iptables isolated validation DEFERRED；繼續 reviewed policy／legacy state migration
fault injection，且不因離線 PASS 啟用 cron。

## 2026-12-04：SQLite 狀態配額故障原子性

【本次目標】補齊有限 SQLite event ledger 在真實 page quota 耗盡時的離線故障證據。

【實際完成工作】將 SQLite 的 `database or disk is full` 明確映射成 policy capacity
error，不掩蓋其他 database error。新增測試在 schema 初始化後將實際 SQLite page
limit 降到目前大小，再持續寫入事件直到 SQLite 回報 `SQLITE_FULL`；驗證失敗事件 ID
沒有部分寫入、先前已提交的 ledger 可重啟並保持 dedup。

【測試與驗收證據】不可覆寫 Windows run
`20261203T233535Z-5c8e81e6ad50`：49 tests，48 PASS、1 POSIX skip。範圍為離線
SQLite／mock firewall；沒有 iptables 套用、runtime detector 或實際 blocking 證據。

【已知問題及限制】這證明 quota 會明確失敗並保留已提交 state，不是資料保留策略、
自動 quota recovery 或 live filesystem-full acceptance。真實 firewall rendering 與
isolated rollout 仍 DEFERRED。

【Git 同步】`ceed00b63a41f47da87562fd56bcff689261d468` 已 push 至
`origin/codex/netguard-engineering-v2`，以 `git ls-remote` 讀回相同 SHA；沒有 main
push、force push 或 merge。

## 2026-12-03：V2 接手與首輪離線修補（進行中）

【本次目標】建立官方排程、確認互斥與環境，優先修補可獨立驗證的風險。

【實際完成工作】遠端分支 fetch 後保留 N0；建立專用工程分支；排程 create/view
及設定讀回；新增 OS 鎖並驗證 contention 和 process death release；SSH 別名
採嚴格驗證；VM 連線阻塞已保存本機 run；Windows harness 改為唯讀預檢。

【技術決策及理由】未知 Host Key 不做 TOFU；WSL 只做離線驗證；不安裝或
替換 Kernel。保留原始 commit 供後續基線量測。先解決秘密 argv、無界限遠端
副作用與 packet header 邊界，避免高風險模組載入。

【系統架構改善】共用 pure byte decoder 由 Kernel adapter 安全擷取 skb prefix。
【防禦能力改善】尚無新增防禦種類；NF_ACCEPT 及後續 INPUT 規則邊界不變。
【效能量測結果】尚無封包處理量／反應延遲數據；不以單元測試耗時替代。
【安全及可靠性改善】排程有效程序互斥，遠端工具無密碼參數、固定 command 與輸出隔離。
【測試與驗收證據】Windows / WSL Python 回歸各 7 項通過；C 驗證進行中。
【Git Commit】起始 `c69e78f`；本輪尚未提交，完成時更新。
【已知問題及限制】兩台 Azure Host Key 未信任；WSL 缺匹配 headers；原有
logger 同步檔案 I/O、detector 共享資料與 shell 規則交易問題仍未修補。
【下一步】完成 C sanitizer、證據與 diff 檢查，提交同步，再接續最高風險項目。

## 2026-12-03：首輪成果與環境初始化完成

【執行日期及時間】2026-12-03，Asia/Taipei；各不可覆寫 run 保存精確 UTC
開始／結束，最新 checkpoint 的本地時區時間見 engineering_state.json。

【本次目標】建立持續自主執行機制，完成指定 VM 初始化與可信建置，修補
可獨立驗證的 Kernel 安全及偵測正確性問題。

【實際完成工作】透過已登入 Azure Portal 的 VM Run Command 取得公用
ED25519 key，核對 VM 後 pin 至 Windows known_hosts；兩台 strict SSH
成功。VM01 補 GCC13/Make，VM02 無需裝套件，兩台建立 user-owned workspace。
VM01 apply 重跑沒有重裝套件。原始／中間／最終模組建置分 run 保存。
首輪初始化 check-only 兩次遇 Windows text stdin CRLF，改 binary stdin
後通過；失敗 run 仍保留，沒有將它們覆寫為 PASS。

【技術決策及理由】保持既有 Secure Boot、Kernel、NSG、sudoers；VM RAM
有限，j1 編譯且 timeout 120 秒。相符 Azure Headers 原已存在，不裝 generic
替代品。未確認 trusted signing path，停在 build-only。選 bounded ordered
workqueue，解決 ingress 可睡眠 I/O，同時清楚公開滿佇列／寫檔遺失。

【系統架構改善】80-byte 有界 IPv4 prefix decoder；來源警報在鎖內 snapshot；
128-entry FIFO 至 worker 的非同步事件路徑，沒有引入 Netlink／daemon 重寫。

【防禦能力改善】rate fixed window 的低速跨窗誤報修補、port/rate suppression、
60 秒 lazy source reuse、capacity misses、64-bit 累積計數。未新增攻擊種類；
NF_ACCEPT 與 INPUT 的範圍差異維持。runtime 防禦正確性仍待驗收。

【效能量測結果】off 狀態普通 SSH banner pilot，Client→Server 5/5，mean
101.397 ms；Server→Client 5/5，mean 101.861 ms。各 5 samples 不報尾端百分位，
不是精確 RTT、啟用後 overhead 或長期可用性。首個 pilot 缺當時 tool/Git hash，
探索使用；後續工具已補 provenance 欄位。沒有封包 PPS 或性能改善數字。

【安全及可靠性改善】不讀 SSH 私鑰、不略過 Host Key；移除密碼 argv 與
破壞 live state 的 harness；排程 OS 互斥與 lifecycle 測試；事件滿載／寫失敗
可見。規則交易與所有權仍 OPEN，未將舊 cron 安裝至 VM。

【測試與驗收證據】最終 Azure build `20261203T140903Z-0006c09d8583` PASS；
原始 build `20261203T135424Z-d7658a756960` PASS。最終 Linux run
`20261203T140922Z-58b4cc7eecbf` 的 Python、C ASan/UBSan 與 shell 預檢 PASS；
Windows `20261203T140911Z-697613411e58` Python PASS，Linux C 明列 DEFERRED。
源碼 hashes 已與最終 Azure build 核對，公開 artifact heuristic secret scan
通過，無兩台管理 IP／私鑰檔名；不將掃描當成無漏洞保證。

【Git Commit】工程變更提交與同步結果於後續 checkpoint entry 記錄；source
在提交前以各 run working-tree hashes 追溯，不把基礎 c69e78f 當已包含新程式。

【已知問題及限制】sig_enforce=Y、未載入模組；無 live detector/rule/block
evidence。worker 不重試、不 fsync，動態 concurrency/unload 未驗收。Legacy
shell 規則管理仍有提前 offset、刪除失敗與規則所有權風險。無新增 Azure
資源、無洪泛／耗盡，無防火牆或管理連線修改；遠端測試程序已退出。
build release directories 保留研究證據。VM 仍 running，未讀到即時剩餘額度，
未自行停止 VM。

【下一步】以 mock 規則 backend 與 crash/failure cases 建立可回復狀態契約，
修補專用 chain／管理來源保護，之後再做 profiling 與唯讀 UI。工程狀態
維持 ACTIVE，不能轉 MAINTENANCE 或宣稱 V2 已完成。

### 最終程式審查補充

偵測器原在取得鎖前取 monotonic 時間，多 CPU 鎖等待可能造成時間窗觀察倒序。
已移到各表鎖內取樣，重新建置 run `20261203T141337Z-bd851514de1e` PASS；
它取代前一個 final 標籤，舊 run 完整保留。此修正沒有改動已通過 sanitizer
的共用 window helper，不無理由重跑相同離線案例。Kernel runtime 併發仍 DEFERRED。

### Git 同步 checkpoint（2026-12-03T22:16:13.416114+08:00）

工程提交 `d9964315dad7c22be543af205d6e3dc944a8646f` 已成功 push 至 `origin/codex/netguard-engineering-v2`；
工作區 kernel bytes 與最終 Azure build source hashes 相符。
main 未修改、未 force push、未自動 merge；完整 raw／Host Key／管理資料未提交。
本 checkpoint 的文件提交可由 git HEAD 追溯，不在檔案內自我引用尚未產生的 SHA。
保存完成後釋放本輪 OS lock；下一輪仍先以 OS 實際鎖狀態取得，不靠 stale PID 或進度字串。

## 2026-12-03：TS1 評估與交易式規則管理

【執行日期及時間】2026-12-03，Asia/Taipei；個別 run 保存 UTC 起訖，最新
本地時區 checkpoint 時間於 engineering_state.json。沿用已授權專用工程分支。

【本次目標】新增 Trusted Signing 工程工作及人工 SOP，唯讀盤點現有信任；
同時完成可獨立進行的規則一致性、事件去重、失敗恢復與管理來源保護。

【實際完成工作】查閱 Microsoft／Ubuntu／Kernel 官方原文；透過 strict SSH
唯讀取得兩台 UEFI/shim/MOK/Keyrings/config；建立兩份 TS1 文件。實作 SQLite
ledger/outbox/cursor/audit、共用 OS policy lock、typed config/event validation、
唯一事件 ID、reconciliation、expiry、unban／owned rollback、專用 Chain adapter。
四個舊 shell 入口全面委派新 CLI，退役 direct INPUT／flat-file 的危險操作。

【技術決策及理由】不為簽章關閉保護。MOK 有正式依據，但缺已驗證的 Azure
開機前 MokManager 操作通道，key creation/import/reboot/Portal 保留 operator-only。
SQL 一次提交 cursor 與意圖，而非等待外部 firewall 的假原子交易；持久 pending
狀態支援 external effect 與確認之間的 crash。default detect_only、high packet
count observe-only、永久 ban opt-in，避免將啟發式訊號自動當作惡意。

【系統架構改善】同一 policy DB 取代多個 flat-file authority；新 Kernel log
使用隨機 per-load UUID＋序號，供跨檔 replay 去重；proc mirror 改成明確的
unverified legacy metadata，不再冒充規則狀態。Kernel hook 仍 NF_ACCEPT。

【防禦能力改善】精確 owned NETGUARD_V2 rules、管理 CIDR 與 SSH RETURN guards，
query 失敗不當不存在；刪除未確認不標 inactive。未知結果重試不新增 duplicate；
rollback 包含 orphan owned rules，保留外部同 IP INPUT DROP。沒有 live blocking。

【效能量測結果】無新 PPS、off/on、CPU overhead 或反應延遲數字；不將測試
耗時或 verified_sources 數量當作性能／新增規則數／packet drop 數。
原始 C helper sanitizer 與跨區正常 pilot 未改動，不重跑來製造進度。

【安全及可靠性改善】root-controlled live code/config/state/alert 路徑；owner-only
state/config、拒絕 unsafe path/symlink、explicit enforce＋--apply、全專案 rollback
另需確認旗標。DB quota、批次與 line limit、source admission limit；到限明確
失敗，不靜默跳過。簽章私鑰沒有產生、讀取或提交，UEFI／信任狀態未改動。

【測試與驗收證據】Windows final `20261203T150810Z-7ed818c2a558` 47 tests，
46 PASS＋1 POSIX skip；Linux `20261203T150830Z-34fe72c9196e` 47 PASS。
包括 batch rollback、ID collision、partial lines、rotation、add/delete/query
failure、未知結果 timeout、source protection、orphan rollback、OS lock、腐損 DB、
以及真 os._exit 在檔案 mock side effect 後恢復。沒有實際 iptables 變更。
Kernel final build `20261203T151349Z-b2c5f776a4d4` PASS，signature metadata
`20261203T151455Z-cd1080d5d7ac` 確認 unsigned／未載入。
完整 trust inventories：`20261203T143936Z-850c59de98be`／
`20261203T143937Z-fe935118318a`。初期 inventory 的 config 長度不足已修正，
用新 run 保留完整配置，舊 run 不覆寫。初期 Windows readonly SQLite 未 close
導致 WinError 32，已修正並增加 corrupt-state／實際程序復原測試；盤點 fixture
跨平台 mock 的兩次 FAIL run 保存後修正，沒有把失敗改為 PASS。

【Git Commit】有效程式、文件與去識別摘要在本輪 commit/push 後另記 checkpoint；
執行時的 source hashes 及起始 Git SHA 保留在每個 run，與 dirty-tree 差異分開。

【已知問題及限制】MokManager 操作性／註冊仍須人工；未簽模組未載入。真實
iptables rendering、live 路徑／管理連線／rollback 未驗收；未部署 cron。部分
chain 初始化在 marker 前中斷會要求人工核對，不能自動接管。舊無 ID 的跨
inode replay、rotation 尾端 drain、同 prefix copytruncate 的完整辨識仍有限。
policy fingerprint 綁 DB，設定 migration／quota 到限恢復及完整 uninstall 待做。
DB snapshot 不代表即時 firewall，own rule absent 不代表外部規則已放行。
沒有新 Azure resources／NSG／security changes，沒有 DoS／異常流量測試。

【下一步】先處理可獨立進行的真實隔離 backend 規格、rotation/quota/migration
故障復原與 readonly 管理介面；不要等 TS1 才繼續，也不重複已有有效證據。
五小時 Automation 已讀回且維持原 id/interval/ACTIVE，沒有 Bridge 或重複排程。

### TS1／policy Git checkpoint（2026-12-03T23:25:13.907991+08:00）

工程 commit `4e8443710c32383d4445817b917e7bcf53fcba81` 已同步並讀回 origin 專用分支 SHA 相同。
final code hashes 與有效 policy tests／Azure build 相符；public artifact scan 及
diff check 通過，無兩台管理位址或 SSH 私鑰檔名，沒有 signing private key。
Windows sandbox 中 Get-Process 未能列出 holder PID；改以仍存活的工具 session
及真實 lock contender 回報 SKIPPED 確認互斥仍有效，不以 PID 列舉結果刪鎖或搶鎖。
完成本 checkpoint 同步後釋放 holder。未修改 main、未 force push 或 merge。

## 2026-12-04：Policy audit quota 保留界線

【執行日期及時間】2026-12-04，Asia/Taipei；offline run `20261203T184028Z-8bd9e7589c9f`。

【本次目標】降低 bounded SQLite state 中 audit 與不可刪事件去重／desired state 競逐空間的風險。

【實際完成工作】audit table 現保留最近 4096 筆；超限前在同一 transaction prune 最舊 audit rows，並在 meta 累加移除筆數及鏈式 SHA-256 checkpoint。status 會回報 retained limit、pruned count 與 hash；event ledger、cursor、ban desired/applied state 沒有自動刪除路徑。

【技術決策及理由】audit 使用有界 retained window 及 cumulative checkpoint，讓 SQLite 優先保留重送去重與可恢復規則意圖。event ledger 達 page quota 仍須透明失敗及人工 retention 決策，不能藉清除 dedup history 偽造恢復。

【系統架構改善】quota policy 從單一 max_page_count 補上 audit retention boundary；不影響 SQLite transaction、outbox、cursor 或 firewall adapter 邊界。

【防禦能力改善】無新防禦種類或 live rule；預設 detect_only 與 management guard 不變。

【效能量測結果】無 PPS、latency、CPU、真實 iptables 或封包阻擋量測；不將本輪 48 個離線測試當作性能證據。

【安全及可靠性改善】新增 fault-injection test 證明跨 restart 的 prune checkpoint 累計、audit 上限和四個唯一 event IDs 均可維持；不載入 module、不連線 Azure、不修改 firewall 或安全設定。

【測試與驗收證據】Windows `20261203T184028Z-8bd9e7589c9f`：48 tests，47 PASS，1 POSIX skip，returncode 0，raw SHA-256 `a53450881b10250962bae88e7483a5139431118b66564c73eafa630be6d45920`。範圍為 offline policy/mock firewall/readonly probe regression；不構成 real iptables rendering、application 或 actual blocking PASS。

【Git Commit】本項程式、測試、文件與 sanitized summary 將於 diff/secret check 後推送至 `codex/netguard-engineering-v2`；不推 main、不 force push 或 merge。

【已知問題及限制】event ledger 本身到達 SQLite page quota 仍會明確失敗；rotation old-inode tail drain、legacy/config migration、真實 iptables isolated acceptance、live management rollback 與 TS1 trusted loading 仍未完成。

【下一步】保持 audit bound，針對 event-ledger quota、rotation 和 reviewed migration 做獨立 fault injection；沒有隔離授權不操作 live firewall。

### Audit quota Git checkpoint（2026-12-04T02:40:30.462355+08:00）

工程 commit `c23613bf91e28d8f506e03913dccae624da4c3e0` 已成功 push 並讀回
`origin/codex/netguard-engineering-v2` 一致。公開 artifact heuristic scan、JSON
parse、staged diff check 均 PASS；raw/private evidence、host inventory 與 key material
未加入 Git。未修改 main、未 force push 或 merge。

## 2026-12-04：Legacy policy state 人工遷移程序

【本次目標】把既有 schema refusal 轉為可審核、可回復的操作決策，並避免以 ad-hoc SQL 或歷史 IP
推定繞過 policy engine 的防護。

【實際完成工作】新增 `docs/engineering/policy-state-migration.md`，規定 private backup/hash、
read-only SQLite schema/integrity inventory、firewall ownership inventory、明確 decision matrix 與
stop conditions。唯一目前支援的結果是保留舊 evidence 後用新 path 建立 empty V2 detect-only state；
legacy DB、flat file、offset、count、推定 active ban 和 untagged INPUT rule 均不自動匯入或刪除。

【技術決策及理由】V2 ledger、cursor、desired state 與 firewall verified presence 沒有可由 legacy
資料可靠推導的同義欄位。保留 source DB 不變、要求新 destination，避免捏造 dedup history 或將舊
log 視為新的 enforcement authorization。若日後需要 converter，它須為獨立、write-new-DB、dry-run
及 offline fault-injection 驗收的工程項目，不能直接修改 production state。

【安全及可靠性改善】文件要求 busy/corrupt/symlink/incomplete inventory 一律 STOP；不以 DB snapshot
宣稱 firewall 現況，亦不接管未標記 INPUT rules。rollback 只停止 V2 processing 並保留兩份 evidence，
沒有提供 firewall flush 或 legacy operational restore 指令。

【測試與驗收證據】本輪不重跑無變動 source 的測試。依據既有 immutable Windows run
`20261204T094225Z-20786d0e39a5`（52 PASS、1 POSIX skip）中 legacy `violations` 與 partial V2
schema refusal/no-mutation cases；此為 SQLite/mock evidence，不是 converter、production backup、
real iptables 或 packet blocking acceptance。

【已知問題及限制】沒有 schema converter、live migration acceptance 或 isolated firewall adapter
evidence。TS1 pre-boot MOK 操作仍 operator-only；不重複不變的 trust inventory。

【下一步】繼續準備 authorized no-egress real-iptables compatibility validation；環境未具備即維持
DEFERRED，並轉向 readonly management/dashboard 與 deployment documentation。

### Legacy migration procedure Git checkpoint（2026-12-04T22:45:08.7327531+08:00）

工程文件 commit `5285674b5781f6177f098f9bf327a4ca1fd4b681` 已 push，並以
`git ls-remote` 讀回 `origin/codex/netguard-engineering-v2` 相同 SHA。JSON parse、
diff check 與 115 個 publishable files 的 heuristic public-artifact scan PASS；這不是
秘密安全保證。未加入 raw/private backup、host inventory、management addresses 或 key material；
沒有 main push、force push 或 merge。
## 2026-12-06：Policy event deadline 單次時計取樣

【本次目標】避免單一 event transaction 恰在兩次 Unix wall-clock 讀取間發生回撥時，產生早於
ledger event timestamp 的 temporary-ban deadline。

【實際完成工作】`Engine._accept` 現在先取得一次 `occurred_at`，同時用於 `events.at` 與
enforced temporary expiry。新增回歸以輸入序列 `100, 50` 模擬第二次讀取回撥，驗證 ledger
timestamp 為 100 且 deadline 為 130；舊行為可能以第二個值導出 80。

【技術決策及理由】這是 transaction 內部一致性修補，不另加不可靠的 process-local monotonic
state，也不改變持久 Unix epoch expiry 的跨重啟格式。單次取樣消除同一 event 的自相矛盾期限，
同時保留未來獨立評估長時間 NTP/人工校時與 live enforcement expiry 語意的界線。

【測試與驗收證據】Windows immutable run `20261206T064434Z-ec49bb95f0fc`：59 tests，
56 PASS、3 platform skips，returncode 0，raw SHA-256
`598bebb7392e5dcc4941741d8161bb64c047e98a63c0f6949d1ffd3d1848e8d2`。範圍是 offline
SQLite/mock-firewall/readonly regression；不是 real iptables、runtime detection、wall-clock
discipline、cross-restart expiration 或 packet blocking PASS。

【已知問題及限制】TS1 trusted signing、isolated real-adapter、controlled rollout 均維持既有
BLOCKED/DEFERRED；本輪沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service
或 policy rollout。

【下一步】僅在 operator 提供已驗證 no-egress isolated environment 時依 isolated-iptables
specification 進行 Stage A read-only snapshot；否則繼續不重複既有證據的 bounded offline/documentation work。

## 2026-12-06：Temporary-ban deadline 回撥不縮短

【本次目標】避免第二個 enforcement event 遇 Unix wall-clock 回撥時，覆寫並縮短既有 temporary-ban deadline。

【實際完成工作】`Engine._accept` 現在對 enforcement event 計算候選期限後，保留它與現有 temporary expiry 的較晚值；新增回歸先在 100 建立 expiry 130，再在 50 接受新 event，驗證新 ledger timestamp 如實為 50 而 expiry 保持 130。

【技術決策及理由】持久 state 仍使用 Unix epoch，避免導入無法跨重啟保存的 process-local monotonic deadline。此變更只保證回撥不縮短已提交 temporary ban；不宣稱可解決長時間校時、前跳、跨重啟或 live enforcement 的 expiry 語意。

【測試與驗收證據】首次 immutable Windows run `20261206T114327Z-fbeda2f61bdf` 因本輪新增分支在不存在舊 ban 時解參照空值而 FAIL（60 tests、3 skips，raw SHA-256 `d31290018def28176bfb9585f5ea808c3f94bcf525b1d3cd32dfe29bc6191443`）；失敗 evidence 保留。最小修正後 replacement Run ID `20261206T114346Z-cf99fd726cd6` PASS：60 tests、57 PASS、3 platform skips，raw SHA-256 `1c877dd24b9bc47e38b012112ada3d0ffa6de1f1dc0890db6e6c8d526b32641c`。範圍僅 offline SQLite/mock-firewall/readonly regression，不是 real iptables、runtime detection、clock discipline 或 packet blocking PASS。

【已知問題及限制】沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 policy rollout。TS1、isolated real-adapter 及 controlled rollout blockers 不變。

【下一步】僅在 operator 提供已驗證 no-egress isolated environment 時依 isolated-iptables specification 進行 Stage A read-only snapshot；否則持續選擇不重跑既有證據的 bounded offline work。

### Temporary deadline non-shortening Git checkpoint（2026-12-06T19:44:04+08:00）

工程 commit `ffa25e1c9a74f4322c893ac25faf1d1d1b03ce44` 已 push，並以
`git ls-remote` 讀回 `origin/codex/netguard-engineering-v2` 一致。JSON parse、
diff check 與 125 個 publishable files 的 heuristic public-artifact scan PASS；這不是
秘密安全保證。未加入 raw/private evidence、host inventory、management addresses 或 key material；
沒有 main push、force push 或 merge。

## 2026-12-09：Policy configuration regular-file boundary

【本次目標】避免 CLI 在任何 state mutation 前直接開啟 symbolic-link 或 special-file
policy configuration，而使 durable policy intent 來自未經檢查的輸入或陷入 FIFO/device 行為。

【實際完成工作】新增 `load_policy_config`：先拒絕 direct symlink，要求 regular file，
開啟後再以 descriptor 確認 regular type，才做 UTF-8/strict JSON/policy parsing。新增目錄
及 symlink configuration regressions，拒絕時不建立 state directory、`policy.lock` 或 SQLite DB。

【測試與驗收證據】Immutable Windows run `20261208T181734Z-8c99fb441408` PASS：69 tests，
62 PASS、7 platform skips，raw SHA-256
`0eb8791234dc4a27eb7cf601437658ee32b06cdc1556e3ee36bfe2c160045094`。範圍僅 offline
SQLite/mock-firewall/CLI input-boundary regression，不是 real iptables、runtime detection、
live configuration ownership、rollout 或 packet blocking PASS。

【已知問題及限制】沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service
或 policy rollout。TS1、isolated real-adapter 和 controlled rollout blockers 不變。

【下一步】僅在 operator 提供已驗證 no-egress isolated environment 時依
isolated-iptables specification 進行 Stage A read-only snapshot；否則持續 bounded offline
hardening，不重跑未變動 source 的有效 evidence。

### Policy configuration boundary Git checkpoint（2026-12-09T02:18:00+08:00）

工程 commit `ef9671c3381100e25920c5637a117783dc47acda` 已 push，並以
`git ls-remote` 讀回 `origin/codex/netguard-engineering-v2` 相同 SHA。JSON parse、
diff check 與 134 個 publishable files 的 heuristic public-artifact scan PASS；這不是
秘密安全保證。未加入 raw/private evidence、host inventory、management addresses 或 key material；
沒有 main push、force push 或 merge。

## 2026-12-09T12:59:55+08:00：本地 VMware staging

使用者新增兩台本地 VM 的部署測試授權。兩台主控台 fingerprint 與 ED25519 handshake
核對後使用 strict SSH；密碼只在 OpenSSH hidden prompt 輸入，不寫檔或 argv。Server
只安裝缺少的 GCC/Make 及必要依賴。bundle SHA-256 與逐檔 source hashes 核對，測試與
編譯降權至既有一般帳號。兩台各 72 Python tests PASS、0 skip，detect-only fixture
含 duplicate 重送後 3 events/2 sources、desired/applied 全為 0；Server 三組 C helper
ASan/UBSan 與 matching-header module build PASS。Run IDs 見 PROGRESS 及 state。

初始 ssh-keyscan 曾因 Windows unsupported KEX method 失敗、-O kexalgorithms 選項亦
不支援；改以 authentication=none 握手只收集公開 key，並在任何密碼傳送前以使用者
VM console screenshot 獨立驗證 fingerprint，再以 StrictHostKeyChecking=yes 登入。
此流程沒有修改原有 known_hosts。首次本機 evidence 摘要匯出碰到 cp950 decode error，
已改明確 UTF-8 後接續匯出，沒有重跑遠端測試或覆寫 immutable summaries。

本地簽章強制為 N、lockdown none，未變更安全保護；Azure TS1 仍維持 BLOCKED。
兩台防火牆 before/after 完整快照 SHA-256 一致。無 module load、host firewall mutation、
cron 或 service。下一步只在可證明 no-egress 的新 namespace 評估 real adapter；
若隔離或 recovery gate 不符即停止 mutation，不把 helper/build/fixture 當成 detection/blocking。

## 2026-12-09T13:09:43+08:00：隔離 real-iptables-nft A–D PASS

新工具 tools/isolated_iptables_acceptance.py 在第一個 rule mutation 前拒絕 initial
namespace／non-root／非空介面、位址、路由；每階段重新確認 no-egress。先以唯讀
unshare probe 證明只有 down addressless loopback，與 host namespace 不同。新
root-owned /opt/netguard-lab/<Run-ID> 的 code/config/state 與 source hashes 驗證後，
90 秒 timeout 下執行四段真實 adapter；group 20261209T050352Z-dd8d265c70c8 全 PASS。
A 20261209T050458Z-82c7144e93e5；B 20261209T050458Z-3e160315e0ee；
C 20261209T050458Z-77859bd2292b；D 20261209T050458Z-0ba23c693976。
保存每個 adapter command/query exit code、private raw snapshots、SQLite status、
config/source hashes。只有合成 intent，沒有 test packets、NetGuard load、host apply
或 service/cron。namespace process 結束，host before/after SHA-256 一致。

實測指出文件原先把 owned rollback 與 complete entry detach 混淆：engine 只移除
DROP，guarded chain 與 tagged INPUT entry 仍在。已修正 isolated specification、
rollout preflight 及 lifecycle 文件；此輪剩餘 artifacts 由 namespace disposal 移除，
不稱 host uninstall。nf_tables A-D 只代表隔離規則 lifecycle，legacy、Stage E、
module producer/runtime、完整 detach 及 live host rollout 仍未驗收。

4 項 isolation-refusal regressions 的首次 ad-hoc invocation 因 test 對 main(argv)
呼叫與入口簽名不符而 ERROR；改為可測試的 main(argv=None)，沒有放寬任何 gate。
canonical immutable Windows run 20261209T050313Z-6745627785e9 PASS：76 tests、8 skips。
source-only packaging helper 另提供可重現 bundle，無 SSH／秘密處理。所有公開 summaries
由取回 archive 驗證 raw hashes 後匯出；host inventory／console images／credentials
邊界留在 ignored local，未讀取私鑰。本機最終 state checkpoint 最初用了錯誤的
policy_engine key 而未寫入，已改用既有 rules_engine schema；沒有重跑遠端測試。
下一步不重跑已有效 A-D，保留 host rollout 與 module no-load gates，持續處理完整
detach／獨立 runtime/recovery 驗收需求。

### 本地 VM acceptance Git checkpoint（2026-12-09T13:11:55+08:00）

工程 commit `be215b6c529e4ea51e296fac2fdda36f9bbea093` 已正常 push 至 `codex/netguard-engineering-v2`，
`git ls-remote` 讀回 SHA 完全一致。151 publishable files 的 heuristic secret scan、
staged diff check、public JSON parse 與 source-only bundle member/hash smoke PASS；
heuristic scan 不構成秘密安全保證。原始 evidence、console images、host key inventories
與管理位址僅在 ignored local。沒有 main push、force push 或 merge。此 docs checkpoint
只記錄上述已驗證工程提交；不改變任何實驗結論或 remote runtime state。

## 2026-12-09T13:48:56+08:00：進一步測試與首次 failure checkpoint

新增 owned detach/uninstall 及 failure/refusal regressions，Windows 86 tests/8 skips PASS
(run 20261209T054757Z-c86d5e7968c7)。首次兩個 packet runs 在 setup gate FAIL：
server 20261209T054323Z-0a09bbc99853、client 20261209T054323Z-3b65e7f3b5be。
raw route show table all 未加 -4，Ubuntu ip 同時輸出 IPv6，subnet family mismatch；
沒有 TCP attempt、沒有 NetGuard rule operation。host combined-output diff 僅增加
iptables-nft 的 legacy-table warning，實際所有 rule lines 一致。原始差異與 failure
summary 保留，namespace process 結束。改正 -4 與 route family gate，後續使用全新
Run IDs／bundle，規則 stdout 與 stderr 分離取證，不重寫舊結果。

## 2026-12-09T14:01:06+08:00：兩種 backend 封閉 TCP／owned uninstall PASS

新增 explicit confirmed detach/uninstall，先 engine rollback/reconcile；拒絕 remaining
DROP 或 foreign chain references，逐條移除 owned guards/marker，最後只 -X NETGUARD_V2，
絕無 flush 或 foreign INPUT rule deletion。若 marker 已刪而 -X 失敗，重試拒絕該
unmarked chain，停止供人工核對；有 offline fault regressions，不冒稱完整 crash recovery。

legacy PASS run 20261209T054856Z-f47d29d7d887；nft 首次正常TCP/actualcounter/detach/
uninstall都成功，但 peer退出後veth非同步teardown尚未完成，run
20261209T054856Z-df7777f70195 FAIL保留。加3秒上限的唯讀empty-namespace wait，
包含成功等待與timeout refusal tests；nft replacement 20261209T055245Z-cb8d2aeafdaa
全PASS，不重跑legacy。每run僅3次普通TCP，兩個PASS各baseline成功、block時timeout
且owned DROP packet counter=1、detach後成功、完整owned uninstall/repeated uninstall、
namespace初始filter rules復原、peer/veth/outer process結束。三種host rule stdout快照
(nft/legacy/native)各自前後一致，stderr另存。producer仍是合成event，不是Kernel偵測。

latest Windows 20261209T055145Z-b0d81e24e096：88 tests/8 skips PASS；Server Linux
ordinary-account同源regression 88/88、0 skips。兩個PASS production policy/firewall
source hashes核對一致。新nft evidence SCP第一次因密碼prompt等候過久連線關閉，
只重傳同一既存archive後核對raw hashes，沒有重跑測試。所有失敗raw、public摘要、
source/config hash保留；不發布管理位址、host identifiers、credentials或私鑰。

另以VMware唯讀CLI檢查recovery：沙箱內inventory顯示0台，沙箱外顯示2台；snapshot
counts為0及1，Tools回報IP未與指定SSH目標完成可靠mapping，故不宣稱Server有snapshot。
未讀取VM私鑰、未建立或恢復snapshot、未重開機或改VM設定。新增local-module-pilot.md
具體規格（舊有效matching-artifact SHA、最多30秒、watchdog/trap、normal traffic only、
stop/recovery gates），未執行。AGENTS no-load/trust條件仍需explicit local exception或
operator signer path及verified recovery；所有獨立可做的本輪policy/firewall acceptance已保存。

### Packet acceptance Git synchronization（2026-12-09T14:03:33+08:00）

工程 commit `85ae4e904f9a9b39bf2c223dc022be529f5d0419` 已正常 push 到專用工程分支並以 git ls-remote 讀回一致。
167 publishable files heuristic secret scan、staged diff check、public JSON parse、accepted
production source hashes核對PASS；heuristic不是秘密安全保證。Linux88/88、Windows
88 tests/8 platform skips及兩個backend的raw hash證據均保留，無需重跑。沒有main/force
push或merge。核心模組仍未載入，project baseline維持ACTIVE、不進MAINTENANCE。

### Module pilot recovery identity clarification（2026-12-09T14:05:32+08:00）

VMware Tools回傳的是guest另一張NIC，而非SSH目標位址。未重跑guest inventory；
以原staging strict-SSH保存的完整interface evidence比對Tools IP，兩台皆唯一對應，
Server有1個既有snapshot、Client為0。管理VM路徑、snapshot名稱與IP mapping僅存
ignored local。未建立/還原snapshot，未驗證還原開機；pilot前仍需確認console/recovery。
此更新修正先前暫列UNMAPPED的狀態，不解除AGENTS module no-load/explicit exception
條件，不改變任何已保存的packet實驗結果或生產source。
