# 受控 Rollout 准入與回退 Preflight（未執行）

2026-12-09 更新：本地 no-egress namespace 的 iptables-nft A–D 已有證據，見
[local-vm-staging.md](local-vm-staging.md)。這僅補上該 backend 的隔離 lifecycle，
不是 host rollout／Kernel runtime PASS。後續獲授權 Stage E 已在兩種 backend 的封閉
veth pair PASS，另新增 explicit detach/uninstall 並取得隔離驗收。rollback 本身仍保留
guarded chain 及 INPUT entry；host rollout 與 host recovery 仍需獨立驗收。

本文件把 V2 policy engine 從離線／mock 證據走向未來 live rollout 前必須逐項完成的
准入檢查固定下來。它**不是安裝腳本、不是現有 Azure VM 的 mutation 授權，也不是
iptables、kernel detection 或 packet blocking PASS**。截至 2026-12-06，所有 live
rollout 仍為 **DEFERRED**。

使用此 preflight 前，操作者必須先確認有明確的變更窗口與環境授權；任何一項無法
證明時，維持 detect-only/offline 狀態並停止。不得以暫時關閉 Secure Boot、放寬 NSG、
全域 firewall flush、啟用 cron 或在一般 WSL／現有 service VM 上試作來補足缺口。

## 准入矩陣

| 閘門 | 最低可保存證據 | 不足時的結果 |
| --- | --- | --- |
| 實際 adapter | 已依 [`isolated-iptables-validation.md`](isolated-iptables-validation.md) 在獲授權、no-egress 環境完成對應階段，且有 backend、before/after snapshot、owned rollback 與 Git/config hash。 | 不進行任何 live policy mutation。mock PASS 不可替代。 |
| module／事件來源 | 若 rollout 需要 kernel producer，TS1 的 signer trust、簽後 artifact 與受控 load/unload 都有各自 evidence；否則明確限定為 userspace fixture，不聲稱 runtime detection。 | 不載入未受信任模組，也不把 alert fixture 當成真實偵測。 |
| 主機身分與路徑 | 目標主機 identity 以既有 pinned OpenSSH host key 驗證；code、config、state 及其父目錄由預期 owner 控制、無 symlink／unsafe writable component。 | 主機或路徑身分未知即停止；不使用 `StrictHostKeyChecking=no`。 |
| 管理與復原 | 待保護的 management source、所有 SSH ports、獨立 recovery 通道、值班窗口與停止責任人事先記錄。 | 沒有獨立復原路徑時不得以 SSH-only 連線修改 INPUT。 |
| 狀態與設定 | 使用 review 過的 config hash；新 state 以 `detect_only` 建立，或已有明確人工 migration record。legacy/partial DB 和 untagged INPUT rules 保持不變。 | 不自動轉換 SQLite、匯入 flat files 或採納／刪除未知 rule。 |
| 可觀察性 | 可保存 command exit code、filter-table snapshot、policy audit、SQLite summary 和 rollback snapshot；它們的範圍標籤不混用。 | 不能只靠 `status`、NF_ACCEPT、單一 console 或 ping 聲稱生效。 |

## 最小變更序列

在所有准入閘門通過後，操作仍必須拆成新的 immutable Run ID；每一段失敗都停止，
不得跳過確認或把前一段 PASS 外推至下一段。

1. 僅保存版本、目標、授權範圍、Git SHA、config hash、state identity 與 firewall
   before snapshot；先執行唯讀 backend／policy checks。
2. 僅依隔離驗證規格完成 owned-chain lifecycle 與 rollback evidence。任何外來 rule、
   duplicate entry、missing marker、query failure 或 guard 排序異常均是停止條件。
3. 以明確管理 source/port 再核對 guards 位於所有 tagged DROP 之前。這只驗證渲染與
   query，不能聲稱一般 SSH 永遠安全。
4. 只有另有授權且前述各項各自 PASS 時，才可執行一個有 expiry 的受控 policy intent；
   每個 external effect 後必須 query，並保存 SQLite desired/applied 與 rule snapshot。
5. 封閉 endpoint 的單次、低速封包行為驗證需要額外明確授權；它不是任何異常流量、
   網際網路封鎖、PPS、latency 或 false-positive 證據。

預設 `detect_only` 不可因為已通過 preflight 自動升為 `enforce`，更不可自動安裝
service 或 cron。mode 變更是獨立 review 決策，且 engine 仍要求 `--apply` 與其既有
path/ownership guards。

## 停止、回退與證據結案

以下任一事件需要立即停止後續 NetGuard mutation：管理連線異常、recovery channel
不可用、host key／path identity mismatch、SQLite refusal、iptables/nft query failure、
snapshot drift、未知 INPUT rule、missing ownership marker、policy fingerprint mismatch，或
任何 query 與預期不一致。停止不是失敗後清理外部規則的授權；只可透過 engine 的
owned rollback 處理 `netguard-v2:` tagged artifacts，絕不 flush firewall 或修改外來
規則。

結案前保存 final snapshot、rollback exit code、仍存在的 guarded empty chain 與 entry、
Run ID、hashes、限制與未測項。final query 只證實沒有 NetGuard tagged DROP 時，只可稱
「owned DROP rollback verified」。若變更窗口要求 entry／chain 也消失，須另以 explicit
detach/uninstall 及 final query 證實；目前只有隔離 nft／legacy evidence，沒有 host rollout
驗收。namespace disposal 不可冒充 host uninstall。這不表示整台主機 firewall 還原。
兩種 backend 的封閉 TCP 對照也不可外推到其他 host／Internet。事故或
異常必須保留 private evidence，公開摘要只保留去識別化結果與重現流程。

目前唯一可安全交接的日常查詢仍是
[`readonly-management.md`](readonly-management.md) 的 SQLite `status`；其 output 是
local state snapshot，不是 rollout readiness、service health 或 live firewall truth。
