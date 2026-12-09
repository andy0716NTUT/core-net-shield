# 本地 VM 部署測試：2026-12-09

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
