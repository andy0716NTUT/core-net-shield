# 本地 VM 部署測試：2026-12-09

## 後續更新：兩種 backend 封閉封包行為與完整 owned uninstall

使用者另行要求「進一步完成測試」，本輪依此進行 Stage E。兩台 VM 各自使用
兩個 unnamed network namespaces，以一組 veth 直接相連，管理 SSH 留在 host。
只有保留測試 `/30` IPv4 網段、veth link-local IPv6，無 default route、gateway、
uplink 或第三介面；每個連線前重驗端點／peer／routes。TCP 端點使用既有非 root
UID，只有 network namespace／policy apply 使用 root。

| 項目 | Server：nft | Client：legacy |
| --- | --- | --- |
| PASS Run ID | `20261209T055245Z-cb8d2aeafdaa` | `20261209T054856Z-f47d29d7d887` |
| 實際 backend | iptables 1.8.10 nf_tables | iptables 1.8.10 legacy |
| 規則前 TCP | 成功，取得預期 reply | 同左 |
| 合成事件驅動 DROP | TCP timeout，owned DROP packet counter = 1 | 同左 |
| `detach --confirm` | DROP／tagged entry 已移除，TCP 恢復 | 同左 |
| `uninstall --confirm` | owned guards／marker／chain 已刪除 | 同左 |
| 再次 uninstall | PASS，無重複副作用 | 同左 |
| 最終 filter rules | 與 namespace 初始 snapshot 一致 | 同左 |
| namespace teardown | peer process／veth 已移除，outer process 結束 | 同左 |
| host nft／legacy／native rules | 三組 before/after 各自一致 | 同左 |

每個實驗只有三次普通 TCP connect。此輪先前 nft cleanup FAIL run 也執行過三次；
FAIL 原文保留，沒有只挑成功結果。Server 新版 Linux Python regression **88/88、0
skips**；Windows run `20261209T055145Z-b0d81e24e096` 為 88 tests／8 platform skips。
兩個 PASS run 的 `netguard/firewall.py`、policy CLI 與 engine source hashes 一致。
因系統 alternatives 不可變更，harness 只將 production adapter 的固定 executable
轉送到實際 `/usr/sbin/iptables-nft`／`iptables-legacy`；不是 mock firewall，CLI 的
explicit apply、ownership、management-source、SQLite 與確認檢查仍照常執行。

新增 CLI 的獨立語意（必須 `mode=enforce` + `--apply` + `--confirm`）：

- `rollback` 仍只移除 DROP，保留 guarded chain／entry，原 contract 不變。
- `detach` 先 durable rollback/reconcile，再刪精確 tagged INPUT entry；保留 owned chain。
- `uninstall` 先 rollback/reconcile，拒絕 active DROP／foreign chain reference，逐條刪
  已驗證 guards／marker，再只刪 `NETGUARD_V2`。沒有 flush，沒有刪外來 INPUT rules。
  如果中斷於 marker 刪除與 chain 刪除之間，下一次會拒絕未標記空 chain，要求人工
  核對；不把未知殘留當成可接管的 chain。刪除／query 失敗不宣稱成功。

失敗與修正：首輪 `20261209T054323Z-0a09bbc99853`、
`20261209T054323Z-3b65e7f3b5be` 在任何 TCP／NetGuard rule 前因混合 route family
停止；已加明確 `-4` 與 family-specific gate。其 combined host output 差異只有
legacy table availability warning，實際 rule lines 一致，後續規則 stdout／stderr
改為分開保存。第二輪 nft `20261209T054856Z-df7777f70195` 的 TCP／counter／
detach／uninstall 都成功，但即時 veth cleanup query 太早而 FAIL；加最多 3 秒、
反覆唯讀驗證的 cleanup wait 後新 Run ID PASS。legacy PASS 沒有重跑。

重現使用新 root-owned bundle，先保留 host 三種 rule snapshots，再在該目錄執行：

```sh
timeout -k 5s 90s unshare --net -- python3 tools/isolated_packet_acceptance.py --run-id <Run-ID> --backend nft
timeout -k 5s 90s unshare --net -- python3 tools/isolated_packet_acceptance.py --run-id <另一個Run-ID> --backend legacy
```

執行前需有明確封閉封包測試授權、既有普通測試 UID（預設 1000，可用 `--test-uid`
指定），並以新的無出口 namespace 開始；不在 host 直接執行。工具不修改 alternatives。
結案需取回 raw、核對其 hash、比對 host snapshots 並確認 outer namespace 退出。

這是**合成事件驅動 policy → 真實防火牆 → 封閉 TCP 行為 → 回退／卸載**的證據；
不是 Kernel producer detection、Internet/VM-host blocking、效能或 false-positive 證據。
Kernel 模組仍未載入，後續具體待核准規格見 [local-module-pilot.md](local-module-pilot.md)。
以下段落保留前一輪 staging／A–D 的時間與範圍。

使用者新增兩台本地 VMware VM 的部署測試授權，角色為 Server／Client。
兩台 ED25519 指紋已與使用者提供的 VM 主控台截圖核對，再用 Windows OpenSSH
`StrictHostKeyChecking=yes` 登入。既有 known_hosts 未修改；專用 host-key 檔、管理
位址、帳號與原始證據都只放 ignored `.netguard-local/`。密碼僅輸入 OpenSSH hidden
prompt，不寫檔、不放 argv、不進 bundle。

## 已取得的證據

| 範圍 | Server | Client |
| --- | --- | --- |
| Staging Run ID | `20261209T045347Z-b4e18d881b1f` | `20261209T045347Z-d2de132a06d5` |
| Linux Python regressions | 72/72，0 skips | 72/72，0 skips |
| Fixture ingest + replay | 3 unique events、2 observed sources | 同左 |
| Fixture desired / applied | 全部 0 | 全部 0 |
| C helper ASan/UBSan | parser、window、queue 全 PASS | 依 Client 角色未執行 |
| Kernel module | matching headers build PASS，未載入 | 未編譯、未載入 |
| Host firewall | 完整 before/after snapshot 一致 | 完整 before/after snapshot 一致 |

兩台為 `7.0.0-44-generic`／x86_64。Server 只安裝缺少的 GCC、Make 與必要相依，
沒有升級現有套件或核心；以既有 UID 1000 一般帳號跑回歸、fixture 與編譯。
GCC 數字版本與核心一致，但 executable label 不同造成 compiler warning；pahole／
vmlinux 不在測試環境，BTF 未生成。`.ko` SHA-256：
`d887b9050ebe2efe883ae8f63231810bccd7887b11caa73d5cc7b0cff1ddda52`。
這是 build evidence，沒有 signer metadata 或 module runtime PASS。

本地觀察到 `sig_enforce=N`、lockdown `none`，未改變任何安全保護。這不是 Azure
TS1 的完成證據，也不授權為載入未簽模組而停用安全機制。此輪沒有載入 NetGuard、
啟用 cron/service 或在 VM host 套用規則。

## 真實 iptables-nft A–D：僅限無出口 namespace

Group Run ID `20261209T050352Z-dd8d265c70c8`，四個階段各有 immutable Run ID：

| 階段 | Run ID | 結果 |
| --- | --- | --- |
| A backend／空白 snapshot | `20261209T050458Z-82c7144e93e5` | iptables 1.8.10 nf_tables PASS |
| B empty owned chain | `20261209T050458Z-3e160315e0ee` | chain、marker、單一 tagged entry PASS |
| C management guards | `20261209T050458Z-77859bd2292b` | guards／protected-source refusal PASS |
| D single expiring intent | `20261209T050458Z-0ba23c693976` | add、query、idempotency、expire、delete、rollback PASS |

使用 `unshare --net` 的新 unnamed namespace，與 PID 1／SSH 的 net namespace
不同；只有 down、無位址的 loopback，IPv4/IPv6 全路由表皆空，無 veth、uplink 或
forwarding path。每階段重新確認隔離；未發送測試封包。root 只用於 namespace 與
真實 firewall 操作，code/config/state 位於新的 root-owned `/opt/netguard-lab/<Run ID>`，
經 source hashes 與 CLI trusted-path gate 驗證。測試在 90 秒 timeout 下進行。

Stage D 的一個保留測試 IPv4 source、1 秒 expiry 與一個合成 port_activity event
只在該 namespace 使用；真實管理來源與 SSH 22 也放入 guards。SQLite active/applied
與規則存在分別查詢，重送不重複計數；到期後確認 desired/applied=0 且 DROP 不存在。
每個 adapter command／query exit code、狀態輸出與 snapshot 的 raw/hash 都已保存。

**實際 rollback contract：移除 owned DROP，保留 guarded chain 與 INPUT entry。**
這不是完整 detach/uninstall。此輪由 unnamed namespace process 退出銷毀殘留 chain／
entry；已確認該 process 結束，host firewall before/after SHA-256 相同。不能將
namespace disposal 當成 VM host 的完整 rollback 功能。

這只構成該 nf_tables backend 的隔離 rule lifecycle PASS。legacy backend、Stage E
封包行為、Kernel event producer、trusted load/unload、完整 uninstall、host rollout
與實際防護仍未驗收，沒有 PPS／latency／false-positive 結論。

## 重現入口

先取得專案 OS lock，獨立核對目標身分並保留既有 host keys。建立 source-only bundle：

```powershell
python tools/package_vm_acceptance.py --role server
python tools/package_vm_acceptance.py --role client
python tools/package_vm_acceptance.py --role isolated_adapter
```

此工具只封裝固定 source directories 的 C/H/Python/shell、Makefile、範例 policy
與 fixture，產生 ignored unique Run ID、`source.tar`、archive hash 與逐檔 hashes；
不含 `.git`、既有 results、key material、host inventory 或帳密。上傳必須使用已核對
host key 的 strict OpenSSH，在新 release directory 解包，先核對 archive SHA-256。
保留 `deployment-source.json`，勿修改已執行 bundle 或重用 Run ID。

一般帳號在 bundle root 執行（用實際 bundle 的 Run ID 取代 placeholder）：

```sh
python3 tools/local_vm_acceptance.py --role server --run-id <Run-ID>
python3 tools/local_vm_acceptance.py --role client --run-id <Run-ID>
```

真實 adapter 必須先通過本文件的 namespace／root path gates；不得直接在 host 執行。
將核對過的獨立 bundle 解包到 root-owned `/opt/netguard-lab/<Run-ID>`，在該目錄執行：

```sh
timeout -k 5s 90s unshare --net -- python3 tools/isolated_iptables_acceptance.py --run-id <Run-ID>
```

工具拒絕 initial namespace、non-root、UP loopback、額外介面、任何 IP／route，且在
第一個 rule mutation 前拒絕。必須另保存 host firewall 前後快照、確認 namespace
process 退出並取回 raw evidence；工具的 stage PASS 本身不代表這兩個外部檢查 PASS。
停止或 timeout 不授權修改 host firewall。每次實驗結案後檢查 diff／secrets，發布
`results/processed/<Run-ID>/` 摘要；raw evidence 留在 `.netguard-local/`。
