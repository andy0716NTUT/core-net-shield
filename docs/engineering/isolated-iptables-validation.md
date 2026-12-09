# 隔離真實 iptables 相容性驗證規格

2026-12-09 更新：本地 VMware 的新 no-egress unnamed namespace 已完成 nf_tables
A–D；後續使用者明確要求進一步測試，Stage E 與 explicit owned detach/uninstall 已在
nft／legacy 兩種 backend 的封閉 veth pair PASS，見 [local-vm-staging.md](local-vm-staging.md)。
host rollout 與 Kernel producer 仍未驗收。以下 DEFERRED 敘述保留原訂規格歷史背景；當前
結果只限已驗證的 namespace，不能外推到 host 或 Azure。

此文件定義 N4 由 mock adapter 走向真實 adapter 前，唯一可接受的驗證
邊界。它是待審核的測試規格，**不是部署指令、不是 Azure 現有 VM 的操作授權，
也不構成 packet-blocking PASS**。目前沒有已驗證的 no-egress 隔離拓樸，因此狀態
為 **DEFERRED**。

## 必要環境閘門

開始前，操作者必須為一次實驗提供下列可保存的證據；任一項缺失即停止，不以
修改 NSG、關閉保護、增加 Azure 資源或借用一般 WSL 環境補足：

1. 實驗主機不是既有 `netguard-server`／`netguard-client`，或已有書面確認其為可
   還原且不承載使用者服務的隔離測試主機。
2. 測試 namespace／VM 沒有對公網或生產網段的出口與轉送路徑；測試封包只在
   該隔離拓樸內的兩個明確命名 endpoint 間往返。不得以封包洪泛、掃描或資源耗盡
   證明隔離。
3. 管理者有主控台或等效的獨立復原通道；SSH 連線來源、port 與預期回退方式已
   記入 run record，且不依賴待測 INPUT 規則本身。
4. `iptables -V`、`iptables -S`、`iptables -t filter -S`、`nft list ruleset` 的唯讀
   快照可辨識實際 backend（nft 或 legacy）與初始規則；若 snapshot 讀取失敗，不能
   將「未知」當成空白 firewall。
5. 測試帳號、Python、受審核 Git SHA、config hash、state 目錄與實驗輸入均位於
   owner-controlled path；state／config 的任何 symlink 或 unsafe writable parent 都
   是停止條件。

上述門檻不允許載入 `net_guard` module；TS1 trusted-signing gate 對 module runtime
仍獨立適用。此規格只評估 userspace policy adapter，且初始 policy 維持
`detect_only`。

## 分段驗證與不可混用的結論

每段採新的 immutable Run ID，保存去識別化 command transcript、exit code、before/
after snapshots、Git/config hashes 與 rollback result。不得將較早段的成功推論為後段
成功。

| 段 | 受限動作 | 可接受觀察 | 不能宣稱 |
| --- | --- | --- | --- |
| A：讀取相容性 | 僅列出版本與 filter table snapshot | backend 可讀；初始 state 被保存 | 可修改規則、可阻擋封包 |
| B：空 owned-chain lifecycle | 僅由 adapter 建立/查詢/rollback `NETGUARD_V2` 與帶 tag 的 entry；不 ingest ban | owned chain 與 entry 可被完整辨識及 rollback | INPUT 既有規則安全、policy 已部署 |
| C：management guards | 在獨立管理 endpoint 與測試 source 下，只檢查 adapter 渲染的 protected-source/SSH RETURN guards 位置 | guards 在 tagged DROP 前，且 rollback 後 snapshot 恢復 | 一般 production SSH 永不會被鎖在外面 |
| D：單一受控 policy intent | 一個文件化測試 IPv4 source、一個限定 expiry、明確 `enforce` + `--apply`；先驗證 query/add/query/expire/delete/query | owned tagged DROP 的 lifecycle 與 SQLite desired/applied reconciliation 一致 | Kernel 偵測有效、攻擊被攔截、效能改善 |
| E：封包行為（另行核准） | 單次、低速、封閉 endpoint 的正常 TCP connect 對照；不產生異常流量 | 指定隔離 source 在規則存在時的本機 ingress 行為改變，回退後恢復 | Internet-facing blocking、PPS、latency、false-positive rate |

段 B--D 不需要、也不得以流量產生器證明成功。段 E 必須在前四段各自 PASS、管理
復原通道仍可用、且有額外明確授權時才可開始；否則保持 DEFERRED。

## 所有權、失敗與回退

- 禁止 `iptables -F`、`-X` 全域清除、`nft flush ruleset`，以及任何未帶
  `netguard-v2:` tag 的 INPUT 規則刪除。未知或外來規則是停止條件，而不是可清理
  的雜訊。
- 每次 adapter mutation 後立即讀取完整 filter snapshot。query failure、backend
  mismatch、duplicate entry、missing owner marker、guard 排序不正確或 SQLite error
  都要停止；不得猜測目前效果。
- 回退只可使用 engine 的 owned rollback，並在 final snapshot 確認沒有 NetGuard
  tagged DROP。實測現有 engine 會保留 guarded empty chain **與 tagged INPUT entry**；
  必須分別記錄兩者，不能聲稱完整 detach/uninstall。此輪 unnamed namespace 結束才
  移除其內的剩餘 artifacts；這不是 host rollback 能力，亦不是全機 firewall 還原。
- 若管理連線異常、對照 endpoint 不能復原、或 snapshot 與預期不一致，停止後由
  操作者透過獨立復原通道處理；Automation 不嘗試修正非 NetGuard 規則。

## PASS 記錄格式

一個真實-adapter PASS 至少要列出：拓樸與 no-egress 證明、backend、測試 endpoint
角色、開始/結束 snapshot hashes、精確 config/source hash、state identity checks、
每一步 query exit code、rollback verification，以及所有未測事項。只有段 D PASS 可
稱為「真實 iptables adapter lifecycle PASS」；只有另行核准的段 E PASS 才能對該
封閉 endpoint 稱為「受控規則行為驗證」。兩者都不是 module detection、全機防護或
一般網路 packet-blocking 證據。

在沒有上述環境與 evidence 時，繼續使用 SQLite/mock evidence 與 readonly status
runbook；不得為了完成此文件而在 Azure、WSL 或現有 service host 上執行任何 mutation。
