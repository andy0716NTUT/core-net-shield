# NetGuard 自主開發、系統驗證與工程優化計畫 V2.0

## 2026-12-03 增補：TS1 Kernel Module Trusted Signing

依使用者新增指示，先查 Microsoft Azure、Ubuntu、Linux Kernel 官方文件，
唯讀盤點兩台現有 VM 的 UEFI/shim/MOK/Kernel keyring 與模組簽章設定。
評估保留 Secure Boot 的 NetGuard 專用簽章與版本重建，保存不可覆寫證據。
工作及一次性 SOP：`docs/engineering/trusted-signing.md`、`trusted-signing-sop.md`。
需要金鑰註冊、重新開機或 Azure Portal 變更時，只整理 SOP，不自行執行。
不得關閉 Secure Boot／Lockdown／Signature Enforcement，不得提交簽章私鑰。
TS1 受阻也必須接續規則一致性、事件去重、故障復原、專用 Chain、管理來源
保護與離線回歸；維持既有五小時官方 Automation，完全不使用 Codex Bridge。

## 1. 專案定位與核心目標

Repository：

https://github.com/andy0716NTUT/core-net-shield

本專案 NetGuard 是以 Linux Kernel Module、Netfilter、封包分析、異常流量偵測及防火牆規則管理為核心的網路防禦系統。

本次目標是將現有專案從初步功能實作，改善為具備以下特性的完整系統工程作品：

- 合理且清楚的系統架構。
- 可信且可驗證的網路防禦能力。
- 穩定的 Kernel Module。
- 可量化的效能及資源使用數據。
- 完整的安全設計及錯誤復原機制。
- 自動化部署與測試。
- 易於操作的管理介面。
- 完整的技術文件與使用手冊。
- 適合研究所書審及教授面試的工程成果。

不要以增加功能數量或程式碼行數作為主要開發目標。

所有重要改善必須具有實際程式、測試、數據或可重現的驗收證據。

---

## 2. 已提供的 Linux 測試環境

使用者已建立兩台專供本專案使用的 Azure Linux VM。

### VM01：NetGuard Server

- Region：Japan East
- Public IP：僅保存在本機 SSH config，不提交管理位址。
- SSH Username：依本機 SSH config。
- SSH Private Key Path：依本機 SSH config；只由 OpenSSH 使用。
- 角色：NetGuard 部署、Linux Kernel Module 編譯、網路防禦及效能驗證端。

### VM02：NetGuard Client

- Region：Australia East
- Public IP：僅保存在本機 SSH config，不提交管理位址。
- SSH Username：依本機 SSH config。
- SSH Private Key Path：依本機 SSH config；只由 OpenSSH 使用。
- 角色：正常測試流量產生、遠端連線驗證、跨主機功能測試端。

### SSH 使用要求

直接使用 Windows OpenSSH。

自行配置以下 SSH Host Alias：

- netguard-server
- netguard-client

配置時保留既有 SSH config，不覆蓋其他主機設定。

SSH 私鑰僅透過 OpenSSH 使用，不讀取、輸出、複製至 Repository、上傳或記錄私鑰內容。

核對主機身分與 Host Key，不得透過關閉 StrictHostKeyChecking 或忽略金鑰不一致來解決連線問題。

若無可信的 Host Key 驗證資訊，標記該連線受阻，先執行本機開發工作。

禁止將 SSH 私鑰、Token、帳號秘密及不必要的主機管理資訊提交至 GitHub。

### Azure 環境限制

兩台 VM 位於不同 Azure Region，不得假設它們位於同一 VNet 或可直接使用 Private IP 互相連線。

實際確認：

- OS 與 Kernel 版本。
- CPU 架構及 vCPU 數量。
- RAM 與磁碟容量。
- 網路介面。
- Public IP 與 Private IP。
- SSH 連線狀態。
- Kernel Headers。
- GCC、Make、Kbuild。
- Netfilter、iptables、nftables。
- Secure Boot 與 Kernel Module 載入限制。
- 現有帳號權限。
- 跨區網路延遲與正常連線品質。

Azure 環境僅用於符合服務政策的正常流量、受控功能測試、部署驗證及低負載效能量測。

禁止在 Azure 執行 DoS、模擬拒絕服務、流量洪泛、資源耗盡或對外部目標進行測試。

不得自行建立額外 Azure 資源、VNet Peering、VPN、Bastion、付費服務或升級 VM 規格。

不得修改 Azure 訂閱、帳務設定及擴大 NSG 公開存取範圍。

需要高負載、異常流量或破壞性測試時，優先使用本機離線測試、合成事件或完全隔離且無外部網路出口的本機測試環境。若環境不存在，保留測試規格並標記 DEFERRED。

---

## 3. 自主執行與排程

本次完全不使用 Codex Bridge。

禁止將工作轉移至 Discord Bot、Gateway、Bridge Worker 或其他自建任務派送系統。

優先使用目前 Codex 官方 Automation 功能，直接在 NetGuard 專案內建立自主開發排程。

### 排程設定

- Automation Name：netguard-autonomous-development
- 執行位置：目前 NetGuard Repository。
- 執行間隔：每五小時。
- 時區：Asia/Taipei。
- 首次執行立即開始。
- 最大並行程序數：1。
- 每次從持久化進度接續工作。
- 不重複執行已有有效證據的工作。
- 前一次尚未結束則跳過本次。
- 額度不足時保存進度。
- 不批次補跑錯過的任務。
- 達成開發目標後進入維護模式。

參考 IDS_APPAD 已成功使用的專案內自主開發模式，但不得修改 IDS_APPAD 的程式、排程或研究資料。

自行建立本專案專用的跨程序互斥鎖。

優先採用由 OS 持有、程序結束後可釋放的檔案鎖或等效機制。

每次執行前必須先取得互斥鎖，完成進度保存後才釋放。

不可藉由刪除仍有效的鎖檔強制取得控制權。

實際建立 Automation 並讀回設定，保存驗證結果。

不假設五小時間隔等於模型額度必然恢復，也不承諾桌面應用程式關閉時仍可正常執行。

---

## 4. 現有專案接手

先核對 Git Repository、本機工作區、遠端分支與歷史提交。

優先檢查：

`codex/progress-2026-11-29`

若已有較新的本機或遠端成果，應保留並接續，不得覆蓋。

閱讀：

- NETGUARD_ENGINEERING_PLAN.md
- docs/engineering/baseline-audit.md
- README.md
- AGENTS.md（若存在）
- PROGRESS.md（若存在）
- kernel/
- scripts/
- tools/
- 現有測試、建置及部署文件。

N0 現況稽核已完成，不需要重新從零分析。

既有稽核可作為初始依據，但重要問題應以最新原始碼及 Linux 實際驗證確認。

建立獨立開發分支，例如：

`codex/netguard-engineering-v2`

若已有適合的工程開發分支，優先沿用，不重複建立。

---

## 5. 六大工程開發主軸

初始資源分配：

1. 系統架構與核心穩定性：25%。
2. 網路防禦能力：20%。
3. 效能量測與優化：20%。
4. 安全稽核及可靠性：15%。
5. 管理介面與 UI/UX：10%。
6. 部署、文件及成果視覺化：10%。

可依實際問題與研究價值自行調整。

---

## 6. 主軸一：系統架構合理化

### 6.1 釐清現行工作流

既有稽核指出系統目前主要採用：

IPv4 ingress → Netfilter PRE_ROUTING → Packet Parsing → Detection → Logging → User-space Rule Processing → iptables INPUT。

先核對實際程式與執行行為，再確認：

- 封包如何進入 Netfilter Hook。
- IPv4 Header 與 Transport Header 如何解析。
- TCP、UDP、ICMP 如何分類。
- 來源 IP 狀態如何保存。
- 偵測條件如何觸發。
- 警報如何傳遞至 User Space。
- 防火牆規則如何建立。
- 暫時封鎖與永久封鎖如何管理。
- 規則如何解除。
- 系統重啟後狀態如何恢復。
- Kernel 與 User Space 資料如何保持一致。

注意目前 Hook 回傳 NF_ACCEPT，實際封鎖由後續 User-space 規則執行。

不得將 Kernel 偵測直接描述成 Kernel 已即時丟棄封包。

### 6.2 改善模組責任

合理分離：

- Packet Parser。
- Detection Engine。
- Source State Tracker。
- Event Transport。
- Policy Engine。
- Rule Manager。
- Ban State Manager。
- Monitoring Interface。
- Management CLI/API。
- Configuration Manager。

不強制大規模重寫，不為了設計模式而增加不必要的抽象層。

優先解決具有實際證據的耦合問題。

### 6.3 Kernel 穩定性

檢查：

- skb 長度驗證。
- IPv4 Header 長度。
- Transport Header 邊界。
- Fragment 封包處理。
- 未知協定處理。
- Null Pointer。
- Array Bounds。
- Integer Overflow。
- Memory Allocation Failure。
- Race Condition。
- Spinlock 使用範圍。
- 共享資料釋放後的使用。
- Module Init 失敗復原。
- Module Exit 資源釋放。
- Hook 註冊與解除順序。

先建立離線或隔離測試。

需要在 Linux 核心中實際載入模組時，必須先確認現有授權、模組相容性、回退方式及管理連線不受影響。

無法安全驗證的項目標記 BLOCKED 或 DEFERRED，不擅自修改 Secure Boot 或全域安全設定。

### 6.4 事件傳遞機制

目前核心事件透過日誌與週期性腳本進入防火牆管理流程。

評估現有機制的：

- 反應延遲。
- 同步寫入成本。
- 事件遺失。
- 重複事件。
- 日誌輪替。
- Offset 管理。
- 處理失敗後重試。
- 狀態一致性。

依實際需求評估是否改用有界非同步事件處理、Netlink、User-space Service 或其他合理方案。

不必強制使用任何特定技術。

先確認資料流及效能證據，再決定是否值得替換。

---

## 7. 主軸二：網路防禦能力改善

### 7.1 建立現有防禦能力矩陣

針對現有程式建立完整能力清單：

- 已實作偵測。
- 已實作阻擋。
- 部分支援。
- 尚未支援。
- 已有實際測試證據。
- 尚未實機驗證。
- 正常流量可能受到的影響。

每項能力須說明適用協定、判定依據、時間窗、狀態管理、封鎖範圍及已知限制。

### 7.2 優先改善既有偵測正確性

優先處理：

- 封包率統計是否正確。
- 時間窗定義是否合理。
- 多目的埠活動與正常多連線的區別。
- 同一來源 IP 的狀態管理。
- 閒置紀錄回收。
- 大量來源狀態時的容量限制。
- 偵測門檻設定。
- 重複警報抑制。
- 暫時封鎖與解除機制。
- 合法來源誤封鎖防護。
- 管理連線保護。

不能只因封包數增加就宣稱偵測到攻擊。

不得將一般高負載流量直接等同惡意行為。

### 7.3 防禦功能擴充

依現況缺口及測試證據，合理選擇少量高價值的防禦機制進行擴充。

可評估：

- 更合理的異常連線行為判定。
- 不同協定的獨立統計。
- 多時間窗判定。
- 有界來源狀態管理。
- 白名單與管理來源保護。
- 可配置的防禦策略。
- 事件風險分級。
- 暫時封鎖、冷卻及解除策略。
- Detect-only 模式。
- 封鎖規則回復機制。
- IPv6 支援的可行性。

優先實現可驗證、可解釋、可配置的防禦能力，而不是無限制加入攻擊名稱。

所有異常情境優先以單元測試、合成事件、離線封包資料及明確隔離的測試拓樸進行。

不得新增對外部目標的攻擊、自動利用漏洞或可被濫用的流量洪泛工具。

### 7.4 規則管理可靠性

現有稽核指出：

- Offset 可能在規則生效前被推進。
- 規則刪除失敗可能仍被標記為解封。
- 多個狀態來源可能不一致。
- 原有 INPUT 規則的所有權不夠明確。

因此必須改善：

- Idempotency。
- Duplicate Event Handling。
- Transaction-like State Management。
- Rule Ownership。
- Atomic Update。
- Failure Recovery。
- Audit Trail。

優先使用 NetGuard 專用的 Chain、明確的規則識別及可回復操作。

不得清空整台主機防火牆或修改不屬於 NetGuard 的規則。

不能因為測試而封鎖 SSH 管理來源。

---

## 8. 主軸三：效能量測與系統優化

參考 IDS_APPAD 的實驗證據管理方式，建立 NetGuard 專用 Benchmark Framework。

### 8.1 建立效能基線

在可安全執行的環境中，分別量測：

1. 未啟用 NetGuard。
2. 原始 NetGuard 版本。
3. 改善後 NetGuard 版本。

固定：

- VM 規格。
- CPU 架構。
- Kernel 版本。
- 測試工具版本。
- 網路拓樸。
- 封包或事件設定。
- 測試持續時間。
- 背景程序條件。
- NetGuard 設定檔。
- Git Commit。

若無法在完全相同條件下取得數據，必須揭露差異，不強行進行公平性不足的比較。

### 8.2 網路與處理效能指標

依實際工作流量測：

- Offered Packet Rate。
- Observed Packet Rate。
- Processed Packet Rate。
- Accepted Packet Count。
- Dropped Packet Count。
- 正常連線成功率。
- 偵測事件數。
- 實際規則生效數。
- CPU Utilization。
- Memory Usage。
- Kernel Memory。
- Event Processing Rate。
- Event Queue Depth（若實際存在）。
- Event Loss Rate。
- Rule Update Cost。

必須區分偵測、警報、規則生效及實際阻擋，不得以其中一項代替全部。

### 8.3 防禦反應時間

建立分段時間戳記：

- T0：受控測試事件開始。
- T1：偵測條件達成。
- T2：事件產生。
- T3：User-space 收到事件。
- T4：防禦決策完成。
- T5：規則實際生效。
- T6：受控驗證確認規則有效。

明確分析：

- Detection Latency。
- Event Transport Latency。
- Decision Latency。
- Rule Application Latency。
- End-to-End Response Time。

跨主機時間不可直接相減，除非已建立可信的時鐘同步與誤差界限。

優先使用同一主機 monotonic clock 進行分段量測。

### 8.4 正常流量影響

建立正常流量對照，評估 NetGuard 是否導致：

- 正常連線失敗。
- 非預期封鎖。
- 額外延遲。
- 封包遺失。
- CPU 負載增加。
- 記憶體使用增加。

Azure 僅執行低負載正常連線與有界的一般效能測試，不將 Azure 作為 DoS 或壓力極限測試場地。

先完成短時間 pilot，再依主機可用資源決定合理的量測規格。

### 8.5 效能瓶頸分析

根據現有稽核，優先確認：

- 每包線性搜尋來源狀態的成本。
- Spinlock Contention。
- 共享資料結構的競爭。
- 日誌同步寫入。
- User-space 頻繁啟動外部程序。
- 防火牆規則重複操作。
- 全量狀態檔重寫。
- Cron 週期造成的防禦延遲。
- 來源狀態未回收造成的容量問題。

依據實際 profiling 與測試證據，評估：

- Hash-based Lookup。
- Per-CPU Data Structure。
- Bounded State Table。
- 非同步事件處理。
- 批次規則更新。
- 更合理的事件驅動架構。
- 有界記憶體配置。
- 更有效率的狀態保存方式。

候選技術不是必做清單。

只有具備合理性與測試證據的改善才應正式導入。

### 8.6 實驗紀錄

每次量測保存：

- Run ID。
- 原始 CSV/JSONL。
- Environment Manifest。
- Git SHA。
- 測試配置。
- 測試開始與結束時間。
- 完成狀態。
- 失敗原因。
- 原始計數器。
- 樣本數與重複次數。
- 實際量測範圍。

適當計算 Mean、Median、Standard Deviation、P95、P99 及信賴區間。

樣本不足時不報告不可靠的尾端百分位。

不得只挑選表現最好的一次實驗。

---

## 9. 主軸四：安全稽核與可靠性

### 9.1 Threat Model

建立 NetGuard 的信任邊界及威脅模型，涵蓋：

- Kernel Space。
- User Space。
- Rule Manager。
- 管理介面。
- 設定檔。
- 日誌。
- SSH 管理端。
- 遠端部署腳本。
- 外部依賴。

辨識：

- 未授權規則修改。
- Command Injection。
- Path Traversal。
- 權限提升風險。
- Log Injection。
- 設定污染。
- 記憶體安全問題。
- 資源無界成長。
- 跨模組狀態不一致。
- 誤封鎖及管理連線中斷。

### 9.2 程式碼與腳本稽核

優先檢查現有 C、Shell、Python 程式。

使用環境適合的工具，例如：

- GCC Warning。
- Clang Static Analyzer。
- cppcheck。
- ShellCheck。
- Python Linter。
- 依賴漏洞檢查。
- Secret Scanning。
- 單元測試及回歸測試。

若環境不支援 Kernel 動態分析工具，不自行修改主機安全政策強行啟用。

安全分析結果須經過人工可理解的程式邏輯驗證，不直接將掃描結果當成已確認漏洞。

每項已確認問題應記錄：

- 影響範圍。
- 發生條件。
- 風險等級。
- 修正方式。
- 測試證據。
- 剩餘限制。

### 9.3 最小權限

- SSH 使用一般測試帳號。
- 只在已有明確授權的必要操作使用 sudo。
- 不擅自配置 NOPASSWD: ALL。
- 不自行修改 sudoers。
- 不以 root 執行一般開發及測試。
- 不新增管理員帳號。
- 不關閉防火牆或安全機制。
- 不在 SSH 命令列傳遞密碼。
- 不將憑證寫入程式碼。

需要額外權限而無法安全完成時，保存阻塞資訊並繼續其他開發工作，不反覆要求使用者介入。

### 9.4 可靠性測試

建立以下受控測試：

- 模組載入與卸載。
- 設定錯誤。
- 事件處理失敗。
- 規則新增失敗。
- 規則刪除失敗。
- 重複事件。
- 狀態檔異常。
- 日誌輪替。
- User-space 服務重啟。
- 正常解封。
- 專案專用規則回復。

故障注入應優先透過 Mock、Dependency Injection、測試替身或可復原的隔離環境。

不得為了驗證故障恢復而故意使 Azure VM 當機、耗盡資源或中斷管理連線。

---

## 10. 主軸五：UI/UX 與管理介面

NetGuard 最終應具備易於展示及操作的管理介面。

優先維持 CLI 的完整性，再建立適合現有架構的本機 Web Dashboard 或其他輕量介面。

不需要部署公開 Web 服務。

### 10.1 Dashboard 功能

至少評估並實作：

- 系統運作狀態。
- Kernel Module 狀態。
- 封包計數。
- 協定分布。
- 即時或近期事件紀錄。
- 防禦事件統計。
- 已封鎖來源。
- 封鎖原因。
- 封鎖時間及預計解除時間。
- 規則狀態。
- CPU/RAM。
- 錯誤及服務健康狀態。
- 設定檔摘要。

### 10.2 操作介面

合理支援：

- 查看狀態。
- 查看及篩選事件。
- 查看防禦規則。
- 調整專案設定。
- 管理專案擁有的封鎖狀態。
- 查詢操作歷史。
- 匯出測試報告。

管理操作必須經由受控後端及結構化 API，不提供任意 Shell Command 執行介面。

高風險操作需明確確認、輸入驗證及回復機制。

若無法完成安全的操作介面，先交付唯讀 Dashboard，避免為追求功能完整而引入新的權限問題。

### 10.3 視覺設計

風格：

- 專業的網路維運監控系統。
- 清晰的資訊層級。
- 合理的圖表及色彩。
- 支援繁體中文。
- 適合桌面瀏覽。
- 具備空狀態、錯誤提示及載入狀態。
- 不過度裝飾。

所有展示數據應來自真實系統或明確標記的 Demo Data。

禁止將 Mock 數據冒充實際防禦成果。

---

## 11. 主軸六：部署、文件與成果視覺化

### 11.1 部署工具

建立或改善：

- Linux 環境預檢。
- Build Script。
- Install Script。
- Start/Stop。
- Status。
- Uninstall。
- Rule Rollback。
- Configuration Validation。
- 測試證據匯出。
- SSH 遠端部署工具。

部署前必須核對目標主機、工作目錄、版本及現有設定。

先進行無副作用檢查，再執行已授權且必要的部署操作。

不得假設 Azure VM 中的 Kernel Headers 一定與 Ubuntu Generic Kernel 相同。

不得為了相容性擅自更換 Kernel、重新開機或停用 Secure Boot。

### 11.2 系統架構文件

產出：

- System Architecture。
- Data Flow Diagram。
- Packet Processing Flow。
- Sequence Diagram。
- Kernel/User-space Boundary。
- Rule Lifecycle。
- Threat Model。
- Deployment Topology。
- Error Recovery Flow。

使用 Mermaid 或其他可版本控制的圖表來源。

架構圖必須反映實際實作，不將未完成的候選設計標示為既有功能。

### 11.3 效能視覺化

依實際數據自動產生：

- CPU/RAM 使用量。
- 網路正常連線效能。
- NetGuard 啟用前後成本。
- 偵測反應時間。
- 防禦流程各階段時間。
- 事件處理效能。
- 規則更新時間。
- 正常流量誤判與誤封鎖結果。
- 狀態表容量與記憶體成本。
- 優化前後對照。
- 穩定性測試結果。
- 失敗及恢復結果。

輸出高解析度 PNG、SVG，以及可追溯的原始資料及分析程式。

建立離線 Engineering Dashboard，呈現：

- 專案架構。
- 主要功能。
- 已驗證能力。
- 效能數據。
- 主要工程改善。
- 安全稽核。
- 測試報告。
- 已知限制。
- 版本及開發歷史。

### 11.4 使用手冊

建立完整使用手冊：

- 系統需求。
- 支援的 Linux 環境。
- Kernel Headers 安裝。
- 編譯方式。
- 安裝與啟動。
- 設定說明。
- 日誌位置。
- 防禦策略。
- 管理介面。
- 正常操作範例。
- 故障排除。
- 解封操作。
- 卸載。
- 規則回復。
- 安全限制。

使用手冊應由實際驗證過的部署流程產生。

不要加入尚未支援的功能或無法執行的指令。

---

## 12. 開發階段

### N1：測試環境與基線準備

- 驗證兩台 Azure VM。
- 建立環境 Manifest。
- 確認 Linux 編譯條件。
- 驗證現有模組的建置與載入相容性。
- 建立安全測試拓樸。
- 建立回退與停止條件。
- 保存原始程式基線。

若跨區 VM 不適合進行精確效能對照，使用單一主機的低負載受控測試、離線測試或本機隔離環境。

不得假設 Namespace 內的流量一定經過 NetGuard。

現有 Netfilter Hook 綁定 init_net，必須確認實際監控範圍及封包路徑。

### N2：現有功能與效能基線

- 驗證實際偵測、日誌及規則管理。
- 建立正常流量對照。
- 建立量測工具。
- 保存原版本性能數據。
- 確認現有防禦限制。

### N3：核心穩定性及工作流改善

- 封包解析正確性。
- 來源狀態管理。
- 事件處理。
- 共享資料安全。
- Kernel Module 生命周期。
- 防禦規則可靠性。

### N4：防禦能力改善

- 根據現有缺口選擇高價值功能。
- 補充正常及異常事件測試。
- 建立誤判控制。
- 改善封鎖及解除流程。

### N5：效能優化

- Profiling。
- 尋找實際瓶頸。
- 逐項改善。
- 相同條件下重新量測。
- 保存前後數據。
- 分析改善成本與限制。

### N6：安全及可靠性驗收

- Threat Model。
- 靜態分析。
- 確認並修補漏洞。
- 失敗處理。
- 權限及規則所有權驗證。
- 受控復原測試。

### N7：管理介面與產品化

- CLI 改善。
- Dashboard。
- 受控管理功能。
- 部署腳本。
- 操作手冊。

### N8：工程成果整理

- 最終功能矩陣。
- 系統架構圖。
- 測試報告。
- 效能分析。
- 安全分析。
- UI 實際畫面。
- 使用手冊。
- 書審用技術成果摘要。
- 個人貢獻與 AI 協作開發範圍。
- 已知限制與後續研究方向。

階段可依實際證據調整順序。

重大穩定性與安全問題可以優先修復，但必須保留原始基線，避免失去效能比較依據。

---

## 13. 自主決策原則

本次不需要使用者逐階段審核。

在已授權的專案範圍內，自行決定：

- 程式架構。
- 資料結構。
- 演算法。
- 測試工具。
- 函式庫。
- UI 設計。
- 程式重構方式。
- 效能量測方法。
- 測試規模。
- 文件格式。
- 開發順序。

遇到一般問題時，自行分析、選擇方案、實作、測試及記錄。

不要將一般技術決策包裝成需要使用者回答的需求。

若遇到以下限制：

- Azure 政策。
- 缺少必要權限。
- 無法驗證主機身分。
- Kernel 不相容。
- 硬體資源不足。
- SSH 無法連線。
- 模型額度不足。
- 缺少隔離環境。

應如實記錄具體阻塞原因，轉向其他可執行工作。

不得擅自擴大權限、突破服務政策、關閉安全機制或虛構測試結果。

---

## 14. 進度持久化

建立或沿用：

- PROGRESS.md
- ENGINEERING_LOG.md
- engineering_state.json
- NETGUARD_ENGINEERING_PLAN.md

每個重要子任務完成後立即更新。

至少包含：

- 目前開發階段。
- 完成項目。
- 最新 Git SHA。
- 重要修改。
- 技術決策及理由。
- 實際測試結果。
- 原始數據位置。
- 已知問題。
- 阻塞原因。
- 下一步。
- 最後更新時間。

每次新 Codex 工作階段必須能只依靠專案內文件及 Git 歷史恢復工作。

不依賴前一個對話仍存在。

---

## 15. 建議成果目錄

沿用既有目錄，不做沒有必要的結構搬遷。

建議補充：

```text
core-net-shield/
├── kernel/
├── scripts/
├── tools/
├── tests/
├── benchmarks/
│   ├── configs/
│   ├── runners/
│   └── analysis/
├── dashboard/
├── docs/
│   └── engineering/
│       ├── baseline-audit.md
│       ├── system-architecture.md
│       ├── packet-processing.md
│       ├── defense-capabilities.md
│       ├── threat-model.md
│       ├── security-audit.md
│       ├── benchmark-methodology.md
│       ├── benchmark-results.md
│       ├── performance-analysis.md
│       ├── deployment-guide.md
│       ├── user-manual.md
│       ├── limitations.md
│       └── admissions-summary.md
├── results/
│   ├── raw/
│   ├── processed/
│   └── figures/
├── PROGRESS.md
├── ENGINEERING_LOG.md
└── engineering_state.json
```

原始實驗數據採不可覆寫 Run ID 管理。

任何修正、重跑或版本變更建立新的紀錄。

---

## 16. GitHub 自動同步

本次已授權自動 Commit 及 Push 至 NetGuard 專用工程開發分支。

不需要逐次詢問使用者。

每次五小時排程完成有效工作後：

1. 檢查 Git Diff。
2. 執行必要測試。
3. 檢查秘密與敏感資訊。
4. 保存實驗結果。
5. 更新 PROGRESS.md。
6. 更新 ENGINEERING_LOG.md。
7. 建立合理的 Git Commit。
8. Push 至專用開發分支。

禁止：

- 直接 Push main。
- Force Push。
- 自動 Merge main。
- 覆蓋使用者既有修改。
- 修改其他 Repository。
- 提交 SSH 私鑰或 Token。
- 提交不必要的 Public IP、管理配置及敏感日誌。
- 提交未確認授權的第三方資料。

若無實質修改，不為了更新 GitHub 而建立空 Commit。

大型 Raw Data 或敏感測試證據保留於本機，GitHub 應提供去識別化摘要、Manifest、雜湊、分析程式及可重現指令。

---

## 17. Azure 資源管理

使用者的 Azure 訂閱具有有限免費額度。

因此：

- 不新增雲端付費資源。
- 不自行升級 VM。
- 不建立不必要的大型資料。
- 不執行長時間無意義的測試。
- 不大量跨區傳輸資料。
- 不啟動無限制背景程序。
- 不開放公開 Dashboard。
- 不自行修改 Azure 帳務或訂閱。

每次測試前確認工作負載及預計資源消耗。

遠端長時間測試必須有明確 Timeout、停止條件及清理流程。

完成後停止本次啟動的測試程序，清除本次測試建立的暫存資源與規則，保留研究證據。

不得自行刪除、停止或解除配置使用者的 Azure VM，除非另有明確授權。

若發現 VM 持續計費或額度不足風險，將具體資訊記錄至進度文件。

---

## 18. 每次排程執行程序

每次 Automation 觸發：

1. 取得專案互斥鎖。
2. 讀取 AGENTS.md、PROGRESS.md 及工程計畫。
3. 核對 Git 狀態。
4. 確認上一階段的完成及阻塞狀態。
5. 選擇最有價值且目前可以完成的工作。
6. 必要時驗證 SSH 與遠端測試環境。
7. 實際進行開發、測試或效能量測。
8. 分析結果並處理錯誤。
9. 保存原始證據。
10. 更新進度及下一步。
11. Commit 並 Push 有效成果。
12. 釋放互斥鎖。

一次模型工作階段可以連續完成多個子任務，不必每完成一項就等待下一次排程。

排程的用途是持續喚醒與恢復開發，而不是限制開發速度。

---

## 19. 進度回報格式

每次有效開發保存：

【執行日期及時間】

【本次目標】

【實際完成工作】

【技術決策及理由】

【系統架構改善】

【防禦能力改善】

【效能量測結果】

【安全及可靠性改善】

【測試與驗收證據】

【Git Commit】

【已知問題及限制】

【下一步】

不以大量 Shell 指令、工具操作紀錄或測試數量代替工程成果說明。

---

## 20. 最終完成標準

只有符合下列條件，才能將 NetGuard 標記為工程基線完成：

1. 系統工作流清楚且符合實際程式。
2. Kernel Module 可在指定 Linux 環境編譯。
3. 已實作防禦能力具有相應驗證證據。
4. 偵測、警報、規則生效及實際封鎖可分別確認。
5. 正常流量影響經過量測。
6. 重要效能瓶頸具有分析證據。
7. 改善前後有合理的同條件比較。
8. 重要安全問題經過稽核與修補。
9. 防禦規則具有可靠的回復機制。
10. 管理介面具備實際可操作或唯讀展示能力。
11. 部署及使用手冊完整。
12. 原始數據、測試與程式版本可追溯。
13. GitHub 保存最新工程成果。
14. 能形成教授可理解的工程技術報告。
15. 未完成的真實環境驗收與研究限制已明確揭露。

即使部分外部測試受 Azure 政策、權限或硬體限制而無法完成，也不得將它們偽裝成 PASS。

可完成的部分形成有明確範圍的 Engineering Baseline V2，受阻項目另列。

完成主要工作後進入 MAINTENANCE，不無限擴充功能或重跑相同實驗。

---

## 21. 立即開始

現在開始執行。

優先建立 NetGuard 專案專用的每五小時 Automation，並完成設定讀回與互斥機制驗證。

接著核對 GitHub 現有研究分支與兩台 Azure VM。

自行決定第一個最有價值且可安全執行的工程工作。

不需要先向使用者提出完整需求清單。

不需要等待使用者逐項核准。

不需要重新開發 Codex Bridge。

遇到阻塞時先完成其他可以獨立進行的開發工作。

把主要模型額度投入實際程式改善、Linux 系統驗證、網路防禦、效能量測、安全稽核、管理介面及工程成果整理。

持續自主開發、驗證與保存成果，直到達成目標或遇到不可排除的環境限制。
