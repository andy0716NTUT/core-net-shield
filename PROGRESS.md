# NetGuard 工程進度

## 本輪：隔離封包行為與 owned uninstall PASS；Kernel pilot 待明確決策

- 新增明確 `--apply`、`--confirm` 的 detach/uninstall：先 durable rollback 與 reconcile，
  只刪 owned jump／guards／marker／chain；active DROP、foreign reference 或刪除失敗即停。
  中斷於 marker 移除與 chain 刪除之間，重試會拒絕未標記空 chain，不自行接管。
- Windows regression `20261209T054757Z-c86d5e7968c7` PASS：86 tests、8 platform skips。
- 首次 nft `20261209T054323Z-0a09bbc99853`／legacy
  `20261209T054323Z-3b65e7f3b5be` FAIL，保留。未指定 -4 的 route query 混入 IPv6，
  closed-topology gate 在任何 TCP／NetGuard rule 前停止。host snapshot 差異只有 legacy
  table availability warning，實際 rule lines 一致；namespaces 已退出。
- 已改明確 -4 及 family-specific route 驗證，rules 與 stderr 分開保存。legacy
  `20261209T054856Z-f47d29d7d887` PASS。第二輪 nft
  `20261209T054856Z-df7777f70195` 的封包／detach／uninstall 都成功，但 immediate veth
  teardown query 過早而 FAIL，保留。新增最多 3 秒唯讀 cleanup wait 及 regression，
  新 nft `20261209T055245Z-cb8d2aeafdaa` PASS；未重跑有效 legacy evidence。
- 兩個 backend 各自 PASS：封閉 pair baseline TCP 成功、單一合成事件的 owned DROP
  counter=1 且 TCP timeout、detach 後 TCP 恢復、owned chain uninstall 及重跑冪等、
  filter rules 恢復初始 snapshot、peer/veth/outer process 結束。每 run 最多三次普通 TCP；
  只限該 pair，不是 Kernel producer／host/Internet blocking 或防護率。
- Windows `20261209T055145Z-b0d81e24e096`：88 tests、8 skips，PASS；Server Linux
  同源新版回歸 88/88、0 skips。兩個 backend 的 production policy/firewall source hashes
  一致；host nft／legacy／native 三種 rule snapshots 前後皆一致。
- `docs/engineering/local-module-pilot.md` 已準備 exact artifact hash、最多 30 秒 load/
  unload、watchdog/trap、normal-traffic-only 與停止/回復條件，**未執行**。AGENTS 的
  trusted-signing/no-load gate 未解除；需明確本地 unsigned pilot 例外或人工 signer path，
  以及 pilot 前核對 VMware recovery snapshot/console。VMware 只做 read-only inventory；
  已用既有 strict-SSH interfaces evidence 的 alternate NIC 唯一核對兩台 VM，Server
  既有 snapshot count=1、Client=0。未建立/恢復 snapshot、未驗證還原、未重開機。
- 沒有 NetGuard module loading、host apply、cron/service、signing/MOK 或保護變更。

## 本輪：本地 VMware staging 與隔離 real-iptables-nft 驗收

- 兩台新本地 VM 已經使用者 VM 主控台截圖核對 ED25519，strict SSH root 登入及
  基本指令 PASS；管理位址、金鑰紀錄與原始 evidence 僅存 ignored `.netguard-local/`。
- Server `20261209T045347Z-b4e18d881b1f`、Client
  `20261209T045347Z-d2de132a06d5` staging PASS：兩台 Linux Python 72/72，0 skips；
  detect-only fixture replay 後各 3 unique events、2 observed sources，desired/applied 均 0。
  在既有一般帳號執行，不以 root 跑開發測試。Server 補裝缺少的 GCC/Make 與相依，
  未升級現有套件或 Kernel。
- Server 在 matching `7.0.0-44-generic` headers 單工作編譯 `net_guard.ko` PASS，
  三組 C helper ASan/UBSan PASS。GCC 版本相同但 executable label 有 warning；缺 pahole/
  vmlinux，BTF 未生成。這些不是 runtime module detection 或 packet blocking evidence。
- 本地兩台 sig_enforce=N、lockdown none，是新環境的原始狀態；沒有改變任何保護。
  兩台 host firewall before/after 快照雜湊一致，沒有 NetGuard module loading、live host
  apply、cron/service 或封包行為驗收。Azure TS1 狀態維持獨立，不外推到本地環境。
- 新工具 `tools/local_vm_acceptance.py` 以 immutable bundle/hash、ordinary-account gate、
  bounded checks 保存 private raw/public sanitized summaries；`tools/package_vm_acceptance.py`
  提供 source-only bundle 重現入口。
- 新 unnamed network namespace 與 host/PID1 不同，只有無位址的 down loopback，無 IPv4/
  IPv6 routes、veth 或 uplink。root-owned code/config/state 的 real iptables 1.8.10 nf_tables
  A–D PASS，group `20261209T050352Z-dd8d265c70c8`；每階段有獨立 immutable Run ID。
  包含 owned chain/entry、management guards、protected-source refusal、單一合成 intent、
  idempotency、1 秒到期與 verified DROP removal。未發送測試封包。
- namespace process 已退出、host firewall snapshot 仍一致。實測 rollback 只移除 DROP，
  會保留 guarded chain **及 INPUT entry**；此輪由 namespace disposal 清除其餘 artifacts。
  已修正文檔邊界，不能稱 host 完整 uninstall。nf_tables A–D 不等於 legacy backend、
  Stage E packet behavior、Kernel detection 或 host rollout；這些仍 PENDING/DEFERRED。
- 新 isolation runner 的拒絕邊界（initial namespace、non-root、extra interface、任何
  address/route、UP loopback）有 4 項 regression。Windows run
  `20261209T050313Z-6745627785e9`：76 tests、8 platform skips，PASS。部署仍在測試階段。

## 本輪：policy input ancestor-path identity

- 設定、alert source 與 explicit rotation predecessor 現在除了既有 direct-file
  symlink／regular-file／check-open device-inode 驗證外，也會拒絕 caller-selected path
  任一 ancestor directory symbolic link。這避免 `linked-parent/config.json` 或
  `linked-parent/alerts.jsonl` 在 file identity 檢查前靜默導向另一個 tree；config refusal
  仍早於 state directory、lock 或 SQLite mutation。
- Windows immutable run `20261209T041716Z-92e58733ade5` PASS：72 tests、8 platform
  skips，raw SHA-256 `6b7312c5ecf816839ef963dbca2df5b54af8cc6b8d60402ba895528ba8e6f87f`。
  新增 config ancestor-link regression；此 sandbox 無建立目錄 symlink 權限，該
  OS-specific integration assertion 正確 skip。範圍仍是 offline SQLite/mock-firewall
  input-path hardening，不是 live filesystem ownership、real iptables、runtime detection
  或 blocking。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 rollout；
  預設 detect_only 與 TS1/real-adapter blockers 不變。

## 本輪：policy input check/open 身分綁定

- `netguard_policy` 的 policy config、policy engine 的 alert source 與 rotation predecessor
  現在會把 pre-open `lstat` 的 device/inode 與 opened descriptor 的 `fstat` 比對；若一般
  檔在兩者之間被替換（包括指向另一個一般檔的連結替換），即 fail closed。config refusal
  發生在 state directory、lock 或 SQLite state 建立前；alert refusal 不寫 event 或 cursor。
- Windows immutable run `20261208T231934Z-3025a24176e0` PASS：71 tests、7 platform
  skips，raw SHA-256 `c3a9123ee07d66d3c0a885e9c590b3d4a6be835985a4aa37c710a5edcb7c9679`。
  新增 config 與 alert replacement mocks。範圍是 offline SQLite/mock-firewall input
  identity，不是 live filesystem ownership、real iptables、runtime detection 或 blocking。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 rollout；
  預設 detect_only 與 TS1/real-adapter blockers 不變。

## 本輪：detect-only 新 state 目錄私有權限時序

- `netguard_policy` 現在在建立新的 detect-only state directory **前**先設定
  `umask 077`；先前只在建立目錄後設定，呼叫端若帶有寬鬆 umask，可能留下可讀的
  durable state tree。既有 state 不會被 chmod 或改寫，live apply 的既有 root-owned
  path checks 亦不變。
- Windows immutable run `20261208T131601Z-e22b50d488bc` PASS：67 tests＝61 pass＋
  6 platform skips，raw SHA-256
  `4333eca2eed29ecb0ec43d036ecfef9c6543f08c5adf7f022617a88b4e9f6854`。新增 POSIX
  regression 以 permissive umask 建立 state，驗證最後 mode 為 `0700`；Windows
  正確標為 permission-bit platform skip。範圍是 offline SQLite/mock-firewall
  state-directory creation，不是 real iptables、runtime detection 或 actual blocking。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 policy
  rollout；預設 detect_only 與 TS1/real-adapter blockers 不變。

## 本輪：policy lock 特殊檔案 pre-open 拒絕

- `netguard_policy` 現在在取得 `policy.lock` 前，除了既有 symlink refusal 外，
  也只接受既存一般檔案。directory、FIFO、device 或其他特殊 lock path 因此不會被
  `open` 交給平台處理或造成等待；拒絕時不開啟／建立 SQLite database。
- Windows immutable run `20261207T124603Z-b1d7c61cce6f` PASS：66 tests＝60 pass＋
  5 platform skips，raw SHA-256
  `f28150304d1842f716bf81e69d493b424131b0ef557edff2e217a503560e8736`。新增 regression
  將 `policy.lock` 設成 directory，確認 detect-only ingest fail closed 且無
  `policy.sqlite3`。範圍是 offline SQLite/mock-firewall lock-path identity，
  不是 real iptables、runtime detection 或 actual blocking。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 policy
  rollout；預設 detect_only 與 TS1/real-adapter blockers 不變。
- 工程 commit `3892e44c9a740152079de69256a9a18be887e38d` 已在本機完成，專用分支的
  push 與 remote readback 於本輪收尾保存。

## 本輪：detect-only state 路徑在 lock 前拒絕

- `netguard_policy` 現在在任何 state directory 建立或 `policy.lock` 寫入前，對所有
  mutating commands 套用既有 ancestor symbolic-link state-path 拒絕。這補上先前由
  `Engine` 拒絕 database parent link 前，CLI 可能已在 `linked-parent/state` 建立 lock 的
  時序；direct Engine、read-only status、database symlink／special-file 與 schema guards
  均保留。
- Windows immutable run `20261207T074826Z-87d3a29cd49b` PASS：65 tests＝60 pass＋
  5 platform skips，raw SHA-256
  `938fed938520a4543cab2b796b346b663feeb8ec49dfeae6334497a45e68686f`。新增 regression
  確認 detect-only ingest 經 `linked-parent/state` fail closed，target parent 保持空白。
  範圍是 SQLite/mock-firewall path identity，不是 real iptables、runtime detection 或
  actual blocking。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 policy
  rollout；預設 detect_only 與 TS1/real-adapter blockers 不變。

## 本輪：policy database parent-path identity 拒絕

- `Engine` 現在在任何 SQLite connect 或新 database bootstrap 前，逐層拒絕
  `policy.sqlite3` 呼叫端指定路徑的 symbolic-link parent；因此直接使用 engine 的
  detect-only 寫入也不能透過 `linked-parent/policy.sqlite3` 靜默導向另一份 state。
  既有 database symlink、非一般檔及 schema refusal 均保留。
- Windows immutable run `20261207T024700Z-0d7fe651b3ff` PASS：64 tests＝60 pass＋
  4 platform skips，raw SHA-256
  `faaee214a43866c8507b55da79182f14714f8aa71bd8e398fe74eae341b9c07e`。範圍是
  SQLite/mock-firewall path identity regression，不是 real iptables、runtime detection
  或 actual blocking。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 policy
  rollout；預設 detect_only 與 TS1/real-adapter blockers 不變。

## 本輪：SQLite policy database 既存特殊路徑拒絕

- `Engine` 現在於 SQLite 開啟前拒絕既存的非一般 `policy.sqlite3` 路徑；directory、
  device 或其他特殊檔不交給 SQLite 判斷或改動。既有 symlink refusal 與新 DB bootstrap
  行為不變。
- 首兩個 immutable Windows runs `20261206T214825Z-77462ec3f3d3` 與
  `20261206T214849Z-79bf2ea4d672` 是 test-fixture lifecycle mistakes，均 FAIL 且保留；
  只修正測試 attribute/backend，產品界線沒有回歸。replacement run
  `20261206T214901Z-15e8883813ae` PASS：63 tests＝60 pass＋3 platform skips。
  範圍是 SQLite/mock-firewall pre-open refusal，不是 real iptables、runtime detection
  或 actual blocking。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 policy
  rollout；預設 detect_only 與 TS1/real-adapter blockers 不變。

2026-12-03，Asia/Taipei。**ACTIVE；Engineering Baseline V2 尚未完成。**
最新精確時間、Git 工程提交及證據索引見 `engineering_state.json`。
分支 `codex/netguard-engineering-v2`；N0 及 d83a4c4 原始基線保留。

## 本輪：alert 與 rotation-tail 一般檔案邊界

- policy ingest 在開啟檔案前後均明確只接受一般檔案；alert source 或
  `--drain-from` predecessor 若是目錄、device 或其他特殊檔即 fail closed，且不建立／
  推進 cursor 或事件。原本的 symlink refusal 與 exact-inode rotation guard 保留。
- Windows immutable run `20261206T164936Z-4033f82b479b`：62 tests＝59 PASS＋3
  platform skips，raw SHA-256 `e11bde90217d04da90f9e9da50bd60c83417c6517b820397c0239c471f7568f9`。
  新增目錄 alert source 與目錄 predecessor 的 cursor/event preservation regressions。
  範圍仍是 SQLite/mock-firewall input-boundary evidence，不是 live alert path、real
  iptables、runtime detection 或 actual blocking acceptance。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 policy
  rollout；預設 detect_only 與 TS1/real-adapter blockers 不變。

## 本輪：temporary-ban deadline 不因回撥縮短

- 第二個 accepted enforcement event 若遇 Unix wall clock 回撥，policy engine 現在保留
  已提交 temporary expiry 與新候選期限兩者的較晚值；因此已存在的 temporary ban 不會
  因較早 wall timestamp 被縮短。新的 event ledger `at` 仍如實記錄其單次取樣值。
- 首次 immutable run `20261206T114327Z-fbeda2f61bdf` 因新空值分支錯誤 FAIL（保留），
  修正後新 Run ID `20261206T114346Z-cf99fd726cd6`：60 tests＝57 PASS＋3 platform
  skips，raw SHA-256 `1c877dd24b9bc47e38b012112ada3d0ffa6de1f1dc0890db6e6c8d526b32641c`。
  證據範圍僅 SQLite/mock-firewall clock fault injection，並非 long-duration NTP、
  cross-restart expiry、real iptables、runtime detection 或 actual blocking acceptance。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或 policy rollout；
  預設 detect_only 與既有 TS1/real-adapter blockers 不變。
- 工程 commit `ffa25e1c9a74f4322c893ac25faf1d1d1b03ce44` 已 push 至專用分支並以
  `git ls-remote` 讀回一致；首次 run 的失敗摘要與 replacement PASS 摘要均已保存。

## 本輪：policy event deadline 的單次時計取樣

- policy engine 現在對每個 accepted event 只讀取一次 Unix wall clock，並以同一
  `occurred_at` 寫入 event ledger 與計算 temporary-ban expiry。這避免一個 SQL
  transaction 的兩次時計讀取剛好跨越回撥時，expiry 反而早於該 event。
- Windows immutable run `20261206T064434Z-ec49bb95f0fc`：59 tests＝56 PASS＋3
  platform skips；新增 injected backward-clock regression，驗證 ledger `at=100`
  時期限仍為 `130`，而不是第二次讀取回撥值所導出的過期時間。範圍僅
  SQLite/mock-firewall/clock-consistency，並非 NTP/手動校時、跨重啟、real
  iptables、runtime detection 或 actual blocking acceptance。
- 沒有 Azure/SSH、module loading、iptables/firewall mutation、cron、service 或
  policy rollout；預設 detect_only 與既有 TS1/real-adapter blockers 不變。

## 本輪：受控 rollout 准入與回退 preflight

- 新增 `docs/engineering/controlled-rollout-preflight.md`，將未來 live rollout 的
  adapter、module/event source、path identity、管理復原、state identity、觀察與
  owned-only rollback 閘門明確化。它要求每段採 immutable Run ID，並把 query failure、
  snapshot drift、未知 INPUT rule、管理連線異常等列為停止條件。
- 文件明確禁止以 mock evidence、SQLite `status`、NF_ACCEPT、一般 WSL 或既有 Azure
  VM 取代隔離 adapter 驗收；不會將 detect-only 自動升為 enforce，亦不授權 cron、
  service、module loading、firewall mutation 或封包行為測試。
- 本輪僅新增交接文件與 README/deployment/limitations links；沒有執行測試、Azure/SSH、
  module loading、iptables、cron 或 policy mutation，故沒有新增 runtime evidence。

## 本輪：以實作為準的威脅模型

- 新增 `docs/engineering/threat-model.md`，列出 ingress skb、event/log、policy config、
  SQLite state、iptables backend、CLI/lock 與 SSH/signing 的資產、可信假設、攻擊者能力
  及失效停止條件。它明確限制 root/config/DB/firewall 可竄改者為現行信任模型外。
- 將 strict parser、SQLite path/schema/fingerprint refusal、management guards、durable
  desired state 與 owned-only rollback 對應到其既有離線/mock 證據；同時明定 packet
  blocking、availability、runtime module 與 real iptables 仍未驗收。
- 本輪僅完成文件與 README/security-audit cross-reference；沒有執行測試、Azure/SSH、
  module loading、iptables、cron 或 policy mutation，故沒有新增 runtime evidence。
- 文件 commit `f1b2a1463f70890ae5dd1aca0571ac6cb6616377` 已 push 至專用分支，
  `git ls-remote` 讀回相同 SHA。

## 本輪：隔離真實 iptables 驗證規格

- 新增 `docs/engineering/isolated-iptables-validation.md`，把未來 real-adapter
  驗收限制為先有 no-egress 拓樸、獨立復原通道、backend baseline 與受控路徑證據的
  隔離環境。文件分開只讀相容性、owned-chain lifecycle、管理 guards、單一 policy
  intent 及需另行核准的低速 endpoint 行為；沒有環境證據即維持 DEFERRED。
- 明定禁止在現有 Azure VM／WSL 進行 mutation，禁止全域 firewall flush、未知規則
  清理、洪泛、掃描或耗盡測試。每個未來 run 需保存 before/after snapshot hashes、
  backend、config/source/Git hashes 與 owned rollback 結果，並不得把 adapter PASS
  說成 kernel detection、一般防護或 packet blocking PASS。
- 本輪只有文件與連結更新；沒有執行測試、Azure／SSH、module loading、iptables、
  cron 或 policy mutation，故不新增 runtime evidence。
- 文件工程 commit `2c5323c9553a3c4c3aea5fc1319c3d980e376c7d` 已 push 至專用分支，
  `git ls-remote` 讀回相同 SHA。

## 本輪：唯讀 state ancestor-path identity 防護

- `netguard_policy status` 不再只檢查最後一層 state directory：指定路徑本身及每個
  既有父目錄都不得是 symbolic link，避免 `linked-parent/state` 仍靜默導向另一份
  SQLite state。state path 必須是 directory；既有 database 必須是一般檔，否則在
  SQLite open 前明確拒絕。拒絕不建立 lock/state、不修補資料庫也不呼叫 iptables。
- Windows immutable run `20261205T103950Z-29782d4deb5c`：58 tests＝55 PASS＋3
  platform skips；新增 symlinked ancestor 與 non-directory state regression，並驗證
  target DB／輸入檔 bytes 不變。範圍僅 SQLite/mock-firewall/readonly probe，不是
  real iptables、runtime detection 或 packet blocking。
- 工程 commit `91bf670f66ab871c45a9959f2ce3f833ed4ac193` 與 checkpoint
  `963a1648b2c43b1c6d61557762fb23d55dbf1956` 已 push 至專用分支，`git ls-remote`
  讀回 checkpoint SHA 一致。沒有 Azure／SSH、module loading、firewall、cron 或
  policy mutation。

## 本輪：唯讀 state directory symbolic-link trust boundary

- `netguard_policy status` 現在在查詢任何 SQLite path 前拒絕 symbolic-link state
  directory，避免以 read-only probe 靜默跟隨目錄連結至另一份 policy state；原有
  database symbolic-link refusal 保留。拒絕時不建立 lock、初始化 state、修補 schema
  或呼叫 iptables。
- Windows immutable run `20261205T053929Z-43b2968785a5`：56 tests＝54 PASS＋2
  skips，新增 symlinked state directory refusal 並驗證目標 SQLite bytes 未變。範圍僅
  SQLite/mock-firewall/readonly probe，不是 real iptables、runtime detection 或
  packet blocking。
- 工程 commit `9abc00861c7d35c79a725101b46c2c5037859998` 與 checkpoint
  `b3b18a8eab7edbacab8f0189899780bd19388527` 已 push 至專用分支；`git ls-remote`
  已讀回 checkpoint SHA 一致。沒有 Azure／SSH、module loading、firewall、cron 或
  policy mutation。

## 本輪：V2 SQLite state 唯讀管理 Runbook

- 新增 `docs/engineering/readonly-management.md`，使目前唯一可安全交接的管理
  路徑明確可重現：`status` 只以 SQLite read-only URI 檢查完整 V2 schema 與指定
  config 的 persisted fingerprint/mode，不建立 state／lock、不修補資料庫，也不呼叫
  iptables。
- 文件列出 `NOT_INITIALIZED`、symlink、schema、fingerprint/mode、I/O refusal 的
  停止條件，以及 `event_count`、desired/applied、cursor、audit retention 的證據
  範圍；任何 state 的 `active` 都不能被稱為 live firewall、kernel detection 或
  packet blocking。README 與 deployment guide 已連結此操作邊界。
- 本輪沒有執行實驗、Azure／SSH、module loading、firewall、cron 或 policy mutation；
  既有 immutable status evidence 仍為 Windows run `20261204T194101Z-16a09a46ea75`
  （54 PASS、1 POSIX skip），不將文件更新說成額外 runtime 驗收。

## 本輪：唯讀 policy status state identity 防護

- `status` 現在先驗證完整 V2 table/column schema、`meta` policy fingerprint 與 mode
  是否吻合指定 config，才輸出 SQLite summary；lookalike/partial state 或不同 policy
  一律清楚拒絕且不修補、初始化或改寫資料庫。
- 輸出仍明示 `READ_ONLY_STATE_NOT_LIVE_FIREWALL`，不把 ledger、desired/applied rows
  或任何 local state 說成目前防火牆、封包阻擋或 dashboard runtime health。
- Windows immutable run `20261204T194101Z-16a09a46ea75`：55 tests＝54 PASS＋1
  POSIX skip，涵蓋 complete-name/malformed-column lookalike 的 byte preservation 與
  status config mismatch refusal。範圍僅 SQLite/mock firewall/readonly probe。
- 工程 commit `21595d7df5ab9292c4d66d07c09d281ef03e53d` 與文件 checkpoint
  `50c8203c08ff7971c2e9e65c8b7e5eb617c60f75` 已 push 至
  `origin/codex/netguard-engineering-v2`，並以 `git ls-remote` 讀回 checkpoint SHA。

## 本輪：legacy policy state 人工遷移程序

- 新增 `docs/engineering/policy-state-migration.md`，將 schema／fingerprint refusal
  接到可審核的 private backup、read-only inventory、decision matrix 與 rollback
  程序。未知、partial 或 legacy SQLite schema 不是可被刪表繞過的錯誤。
- 現有唯一受支援結果是保留舊證據、另建 empty V2 **detect-only** state；不搬移
  legacy event ID、count、offset、推定 ban 或 untagged INPUT rule。任何 converter
  都仍是未實作的獨立工程項目，必須寫新 DB 並有 offline fault-injection evidence。
- 本輪是文件化的安全操作邊界，沒有 SQLite conversion、iptables、Azure、cron、
  module loading、runtime detection 或 packet blocking 實驗；有效 schema-refusal
  evidence 仍是 Windows immutable run `20261204T094225Z-20786d0e39a5`。

## 本輪：既有／legacy SQLite state 遷移防護

- policy engine 現在會在 schema 寫入前盤點既有 SQLite user tables。只接受完整、
  已知的 V2 schema；未知 legacy table 或 partial V2 state 一律拒絕，要求人工
  reviewed migration，且不新增 V2 tables、不改寫原始資料。
- Windows immutable run `20261204T094225Z-20786d0e39a5`：53 tests＝52 PASS＋1
  POSIX skip，涵蓋 legacy `violations` DB 與 partial V2 `meta` DB 的 byte/state
  preservation。先前同輪 `20261204T094159Z-819e24a23afb` 因測試驗證連線未關閉
  而 FAIL，已保留；修正僅在 tests，並以新 Run ID 通過。
- 這是 migration refusal／SQLite mock evidence，不是 legacy data conversion、
  quota recovery、real iptables、runtime detection 或 packet blocking。

## 本輪：輪替舊 inode 尾端排空

- alert log 的 rename rotation 新增呼叫端明確指定的 `ingest --drain-from <rotated-file>`。
  只有該檔 device/inode 精確吻合持久 cursor 的前一 inode，才會先排空 checkpoint 後的
  完整舊尾端、再處理新 stream；兩者與 cursor 在同一 SQLite transaction 提交。
- 不猜測 `*.1` 名稱或掃描目錄。替換 inode、同一路徑／symlink、尾端超過 256 KiB 或
  未完成行全部拒絕，cursor 不前進；未提供受驗證舊 inode 時仍如實報 `GAP_POSSIBLE`。
  這不是 copytruncate 或真實 firewall 驗收。
- Windows immutable run `20261204T043559Z-d465c222dd1e`：51 tests＝50 PASS＋1 POSIX
  skip，涵蓋成功排空與替換 inode 拒絕；範圍為離線 SQLite／mock firewall。

## 本輪：TS1 Trusted Signing

- 已依 Microsoft Azure、Ubuntu、Linux Kernel 官方文件確認正式 MOK／sign-file
  路線與必要條件；自訂 UEFI image 路線需額外 Gallery resources，維持 DEFERRED。
- 兩台唯讀盤點：UEFI/shim/MokManager、MOK/UEFI public trust、Kernel keyrings、
  config、Secure Boot enabled、integrity lockdown、runtime sig_enforce=Y。
- 只有 Canonical 等既有信任，未見 NetGuard enrollment；pending import/delete 空。
  CONFIG_MODULE_SIG_FORCE 未設不代表 runtime 允許未簽模組。
- 原始與最新 .ko 都沒有 signer/sig_key/sig_hashalgo 或 signature trailer，未載入。
- 可行性：`docs/engineering/trusted-signing.md`；一次性人工 SOP：
  `docs/engineering/trusted-signing-sop.md`。**沒有產生 signing key、匯入 MOK、
  重開機、修改 Portal、Secure Boot、Lockdown 或 Signature Enforcement。**
- **人工前置仍受阻**：Azure 上可操作開機前 MokManager 的通道未實證，不能
  將 OS／GRUB Serial Console 可用當作可註冊證明；不自動進行這些步驟。

## 本輪：規則一致性、事件去重與復原

- SQLite event ledger＋desired-state outbox＋cursor＋audit 同交易；state OS lock
  讓 CLI／四個 shell 入口共用序列化。cursor 推進後，失敗意圖仍 durable 可重試。
- 新增／刪除必須 query 確認；失敗保持 pending_add/delete。涵蓋實際子程序
  在 mock external effect 後 os._exit、重新啟動、未知結果 timeout 及資料庫損壞。
- 新核心警報有 per-load UUID＋序號；重複／輪替後相同 event_id 只計一次。
  舊無 ID log 的跨 inode 語意去重與 rotation tail drain 仍有限制，明確列出 gap。
- 專用 NETGUARD_V2、ownership tags、protected source CIDR、SSH RETURN guards。
  不改他人 INPUT DROP，不 flush 全機規則；orphan owned rule 可明確 rollback。
- 預設 detect_only，高封包數預設只觀察，永久 ban 預設關閉；live 必須 root-owned
  受控安裝、owner-only config/state、enforce＋--apply，仍未部署。
- SQLite hard page quota 的實際 `SQLITE_FULL` 離線故障注入已驗證：完整提交的
  event ledger 維持可重啟去重，觸發限制的 event transaction 完整 rollback，且
  回報明確 capacity error；不將 quota 誤稱自動恢復或刪除 dedup history。
- 舊四個腳本已委派統一 engine；危險 reset/cron/load/ban 等入口明確退休。
  proc 舊 mirror 標為 unverified，啟發式計數不再標成已確認 DDoS。
- 文件與可重現合成資料操作：`docs/engineering/rule-lifecycle.md`。

## 本輪驗收與證據

- Audit quota handling：`20261203T184028Z-8bd9e7589c9f`，Windows 48 tests＝47 PASS＋
  1 POSIX skip。audit retention、跨 restart prune checkpoint、event ledger 保留均為
  offline/mock PASS；不是實際 iptables、封包阻擋或完整 quota recovery PASS。
- SQLite event-ledger page quota：`20261203T233535Z-5c8e81e6ad50`，Windows 49 tests＝
  48 PASS＋1 POSIX skip；實際 SQLite quota signal 的離線／mock backend evidence，
  不是 real iptables、封包阻擋或 quota recovery PASS。
- Windows：`20261203T150810Z-7ed818c2a558`，47 tests＝46 PASS＋1 POSIX skip。
- Linux：`20261203T150830Z-34fe72c9196e`，47 PASS、0 skipped，含真 shell wrappers。
- 最新 Azure build：`20261203T151349Z-b2c5f776a4d4` PASS；僅建置，未簽署／載入。
- 最新簽章 metadata：`20261203T151455Z-cd1080d5d7ac`，unsigned／未載入。
- 完整 trust config：Server `20261203T143936Z-850c59de98be`、Client
  `20261203T143937Z-fe935118318a`。公開摘要在 `results/processed/<run>/summary.json`。
- 失敗 runs 保留；raw／公用憑證細節及 host 管理資料在 `.netguard-local/`。
  舊有效 C sanitizer／正常連線 pilot 未重跑。原始／首輪證據在工程歷史中保留。
- 上述 policy 是 mock／offline，不是實際 iptables 或封包阻擋 PASS。

## 接續順序

1. 優先獨立工作：無出口隔離環境的真實 iptables-nft/legacy 相容性規格／驗證；
   環境不具備則 DEFERRED，不為測試擴大權限、改主機安全設定或 VM 防火牆。
2. rotation 舊尾端 drain、event-ledger quota 到限恢復、策略／legacy state migration
   的離線故障注入；audit retention 已降低 audit 競爭，但不刪去重歷史來假裝容量
   恢復，也不接管無標記舊 INPUT rule。
3. 規則 live rollout／路徑權限／管理連線及回退需額外實證；不因 mock PASS
   就啟用 cron。UI/Dashboard、完整部署生命週期與最終成果報告尚未完成。
4. TS1 只等人工確認 console／registration／reboot 窗口；不阻止其他工作，
   沒有新證據不重複盤點同一信任狀態，也不重做 N0 或既有有效實驗。

官方五小時 Automation 維持 ACTIVE，已 view／讀回核對，仍只用官方排程、
不使用 Bridge。每次先取得 OS 鎖，完成 checkpoint、測試、秘密檢查與 Git
同步後再釋放；電腦／桌面應用需運作，不保證額度恢復或未來觸發必然成功。

## 本輪：Policy configuration input boundary

- CLI 現拒絕 policy configuration 的 symbolic link、目錄與其他非一般檔，且在
  開啟後再次以 descriptor 驗證；拒絕發生在建立 state directory、policy lock 或
  SQLite state 前。這是 offline CLI hardening，不是 live path-permission、adapter、
  rollout 或 packet-blocking acceptance。
- Immutable Windows run `20261208T181734Z-8c99fb441408` PASS：69 tests（62 PASS、
  7 platform skips），raw SHA-256
  `0eb8791234dc4a27eb7cf601437658ee32b06cdc1556e3ee36bfe2c160045094`。沒有 Azure/SSH、
  module load、iptables/firewall mutation、cron、service 或 rollout。

本輪工程提交 `4e8443710c32383d4445817b917e7bcf53fcba81` 已 push 並讀回遠端 SHA 一致。
後續僅 checkpoint 文件提交；最新 HEAD 由 git log 取得。

Audit quota engineering commit `c23613bf91e28d8f506e03913dccae624da4c3e0` 已 push 至
`origin/codex/netguard-engineering-v2`；無 main push、force push 或 merge。

SQLite quota atomicity commit `ceed00b63a41f47da87562fd56bcff689261d468` 已 push 並以
`ls-remote` 讀回相同 SHA；範圍仍為離線 SQLite／mock firewall，不是 runtime blocking。

Rotation-tail engineering commit `178246adf36ce23d4b555317f5e07a184636a0c3` 已 push，
並以 `ls-remote` 讀回相同 SHA。範圍仍不是 live iptables、packet blocking 或 rotation
loss=0 證據。

State-schema refusal engineering commit `d6ab0785e246ce5c6ee383aedc66f9ebe189e7b8` 已 push，
並以 `ls-remote` 讀回相同 SHA。範圍為 offline SQLite schema refusal，並非 legacy
migration conversion 或 live rollout 驗收。

Reviewed migration-procedure commit `5285674b5781f6177f098f9bf327a4ca1fd4b681` 已 push，
並以 `git ls-remote` 讀回相同 SHA。它定義 preserve-and-start-fresh 的安全邊界，並不
提供 legacy conversion、真實 firewall migration 或 packet blocking 證據。
