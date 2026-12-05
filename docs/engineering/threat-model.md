# NetGuard V2 威脅模型與信任邊界

2026-12-06。此文件描述目前 repository 內的 V2 實作與尚未驗收的邊界；它不是
live deployment、packet blocking 或完整安全驗收的證明。對照實際資料流請見
[`system-architecture.md`](system-architecture.md)、policy 行為與恢復語意請見
[`rule-lifecycle.md`](rule-lifecycle.md)。

## 安全目標與非目標

目前可驗證的目標是：不可信警報資料不能讓 policy engine 產生任意規則、管理來源
與 SSH 不能成為 engine 的封鎖對象、重複事件或 process crash 不應造成已提交事件
的重複計數，以及 policy state 不能因為唯讀查詢而被靜默修補或導向另一個路徑。

本版本不主張偵測本身準確、能抵抗 DoS、涵蓋 IPv6/轉送/所有 network namespaces，
也不主張 `NF_ACCEPT`、SQLite `active` 或 mock backend 等同 kernel 丟棄封包。尚未
完成 real iptables adapter、模組 runtime、封包阻擋與正式服務部署的驗收。

## 資產、主體與信任分界

| 資產／邊界 | 可信假設 | 主要風險 | 現有控制與驗證範圍 |
|---|---|---|---|
| ingress skb 與來源位址 | 外部封包完全不可信 | malformed/nonlinear packet、fragment、解析誤判與資源壓力 | bounded IPv4 decoder、最多 80-byte header prefix、fragment/未知協定放行；C helper tests/ASan/UBSan，不是 kernel runtime evidence |
| kernel event queue 與 `alert.log` | module worker、受控 log path 才可產生事件；log 內容仍不可信 | softirq I/O、queue overflow、log injection、partial/rotated log | bounded FIFO、ordered worker、strict parser、event ID；寫入失敗/斷電與 runtime unload 未驗收 |
| policy config | operator-controlled、owner-only production path（尚未部署） | mode downgrade、過大/錯誤 CIDR、解除管理保護 | strict JSON/type/range parsing；enforce 必須有 explicit protected source，SSH port 22 必須存在；離線 tests |
| SQLite DB、cursor、audit | local filesystem path 與 DB 為待驗證輸入 | symlink redirection、legacy/partial schema mutation、state exhaustion、tamper | status 拒絕 symlink ancestor/non-directory/non-regular DB，schema/fingerprint/mode 必須完全吻合； transaction、quota、legacy-refusal offline tests |
| iptables adapter 與 `NETGUARD_V2` chain | backend output 必須再次 query 確認；未標記規則不屬於本系統 | rule ownership confusion、SSH lockout、partial apply/delete failure | intended owned chain/tags、protected-source/SSH guards、pending retry、owned-only rollback；只有 mock backend 驗證 |
| local CLI 與 shell wrappers | 呼叫者不提供 arbitrary shell fragments；OS lock 可序列化 V2 操作 | command injection、concurrent state writers、危險 legacy mutation | strict arguments、legacy mutation entrypoints retired、per-state OS lock；沒有 live installer/service acceptance |
| SSH/Azure 管理與 module signing | OpenSSH 私鑰只由 OpenSSH 使用，host key 已由可信通道 pin | MITM、憑證洩漏、未簽 module 載入、管理面被中斷 | `StrictHostKeyChecking=yes`、pinned keys、read-only signing inventory；MOK/signing/reboot 仍 operator-only |

## 攻擊者能力與處理原則

1. **網路攻擊者**可送入任意 IPv4 封包、觸發啟發式或造成 queue/state capacity 壓力。
   Parser 失敗、fragment 或未知協定一律不啟動偵測；queue 滿會計數且丟棄新 alert，
   因而可造成偵測遺失，不能宣稱可用性或抗洪泛。
2. **log/event 注入者**可使 parser 接收的行包含錯誤編碼、意外 JSON 或重複 ID。
   只接受精確 structured schema 或受限 legacy pattern；事件 ID、IPv4 與 reason 都會
   再驗證。相同 ID 且不同 payload 拒絕，單純重送不重複計數。
3. **本機低權限使用者或被污染路徑**可嘗試以 symlink、FIFO、partial DB 或過時 state
   欺騙 status/engine。唯讀 status 在 SQLite open 前拒絕上述 path identity 異常；
   已存在 DB 僅接受完整 V2 schema，未知/partial state 不會被自動遷移或修補。
4. **外部效果不確定或 process crash**可能發生在 rule command 之後、DB 更新之前。
   desired state 先 durable commit，reconcile 以 query 驗證，失敗維持 pending；此語意
   已在 mock/subprocess-crash tests 中驗證，尚未於 real iptables 驗證。
5. **有本機 root、可修改 config/DB/firewall 或控制 kernel 的攻擊者**超出本版本信任
   模型；SQLite 與 userspace policy 無法對抗其竄改。部署前須建立 owner-only path/
   permissions 的獨立驗收，不以目前文件或 mock 測試替代。

## 失效安全與操作停止條件

- DB capacity、schema、fingerprint/mode 或 path identity 異常時，停止該操作並保留
  checkpoint；不刪 event dedup history、不初始化替代 state，也不自動開始 migration。
- policy parse 或 management protection 異常時，拒絕 enforce。detect-only 不建立 backend。
- backend query/add/delete 結果不一致時，保留 `pending_add`/`pending_delete` 與 audit，
  不把 rule 宣稱為已套用或已移除。
- host-key mismatch、未知 SSH identity、module signature/trust 不足，或隔離環境不存在時，
  停止遠端或 firewall 動作。不得以 WSL、現有 Azure VM、global flush、關閉 Secure Boot
  或安全設定變更來繞過。

## 剩餘驗收項目

real adapter 的 read-only backend snapshot、owned-chain lifecycle、management guards
與 rollback 必須只在授權的 no-egress isolated environment 中，依
[`isolated-iptables-validation.md`](isolated-iptables-validation.md) 分段進行。路徑權限、
正式 service lifecycle、module loading、真實 detection 到 packet blocking、正常流量
影響及 availability/pressure 行為均仍是 DEFERRED/BLOCKED；不得將本威脅模型當作這些
項目的 PASS 證據。
