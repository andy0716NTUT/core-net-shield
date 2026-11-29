# NetGuard N0 系統現況稽核

2026-11-28。P1，規劃投入 40%。基線為 `main` 的 `d83a4c40c473fae69cd194656924f22a20237440`。工作樹開工時只有使用者新建的 `NETGUARD_ENGINEERING_PLAN.md` 未追蹤。N0 稽核交付為 **PASS**，實機能力按下表列證。Linux VM／SSH 與 N1 Linux 測試 **DEFERRED**。N2 至 N8 **PENDING**。

## 實際架構與執行邊界

IPv4 ingress 經 Linux Netfilter `PRE_ROUTING` hook → `parse_packet` → `detect_packet` → `logger` → `alert.log` → root cron 執行 `autoblock.sh` → 更新違規紀錄與 `iptables INPUT` 規則。`cleanup.sh` 管理暫時封鎖，`unban.sh` 支援人工恢復。`/proc/net_guard` 顯示模組計數及同步的封鎖名單，實際規則以防火牆為準。

| 元件 | 入口與權限 | 已核對的行為 |
|---|---|---|
| Linux 核心模組 | `kernel/Makefile`、`kernel/main.c:32–96`、`kernel/packet_hook.c:26–145`。匹配執行中的 kernel headers、C 編譯器與 Kbuild。載入／卸載需要系統權限。 | Hook 註冊在 `init_net`，解析 IPv4 TCP、UDP、ICMP，送偵測器後回傳 `NF_ACCEPT`。解析失敗也放行。沒有核心直接丟棄路徑。 |
| 事件及規則 | `kernel/detector.c:64–254`、`kernel/logger.c:54–145`、`scripts/autoblock.sh:30–124`、`scripts/cleanup.sh:16–70`、`scripts/unban.sh:31–88`。 | 高流量與多目的埠啟發式警報寫檔。使用者空間依警報中的來源 IPv4 累計，具暫時／永久封鎖狀態。核心 hook 範圍與 `INPUT` 實際防禦範圍不同，不能以 hook 捕捉結果推論轉送或所有網路命名空間已受保護。 |
| 操作介面與部署 | `kernel/proc_interface.c:88–196`、`scripts/netguardctl.sh:27–236`。 | 已有 CLI 查看狀態、警報、違規與封鎖，亦可操作規則、載入模組、清日誌和安裝 root cron。cron 預設每分鐘處理警報、每五分鐘清理。未找到 Web UI、systemd unit 或 Windows 本機防禦程式。 |
| Windows 測試入口 | `tools/test_net_guard_windows.py:25–118,151–222`。 | Python 標準函式庫即可顯示 `--help`。正式測試路徑才找 OpenSSH、SCP 與遠端權限。遠端腳本用合成警報驗證下游規則、狀態和解封，還會變更遠端測試檔案與規則。 |

`README.md` 是主要說明。`docs/report.docx` 在 HEAD 的 Git blob 與本機檔案均為 0 bytes，無法提供歷史測試證據。未找到已追蹤的 `AGENTS.md`、一般 `PLAN.md` 或 `PROGRESS.md`。工程計畫和本稽核記錄分開保留。

## 功能矩陣與可驗證範圍

| 能力 | 程式現況 | N0 實證與限制 |
|---|---|---|
| IPv4 TCP／UDP 多目的埠活動偵測 | **已實作**。依來源 IP 記錄時間窗內不同的目的埠，達條件會記錄警報。 | 靜態證據 `detector.c:90–136,203–234`。封包偵測、正常多連線誤判與規則生效 **DEFERRED**。 |
| IPv4 單一來源高封包率警報 | **已實作**。對支援的協定累計封包和位元組，以封包數作實際觸發條件。 | 靜態證據 `detector.c:141–192,236–254`。時間窗依抵達封包更新，計數變數名與真正 PPS 不等價。未證明分散來源或連線狀態攻擊防禦。 |
| 暫時／永久封鎖、人工解封 | **已實作**。由腳本維護封鎖規則與本地純文字狀態。 | Windows 工具的三組現有斷言涵蓋暫時清理、永久狀態持續和人工解除。這些是合成警報後的斷言，Linux 本輪未執行。人工封鎖由不同事件類型記錄，期限語義需明確驗證。 |
| 狀態與操作 CLI | **部分實作**。`netguardctl` 與 proc 介面可讀狀態，proc 名單有容量上限。 | proc 同步為盡力而為，防禦狀態有三來源。CLI 的 Linux 操作及多來源一致性 **DEFERRED**。未找到圖形介面。 |
| IPv6、應用層偵測與核心直接攔截 | **未實作**。 | 此次不擴充。無實測證據支持此類防禦。 |
| Windows 離線 CLI 相容性 | **PASS**。 | 在現有 repo 執行 `python tools/test_net_guard_windows.py --help`，exit `0`，顯示使用說明。參數解析先於 `ssh`／`scp` 檢查，未連線或執行遠端路徑。 |

## 技術債與改進排序

| 優先 | 來源與風險 | 建議、驗收與回退 |
|---|---|---|
| 1 次階段候選 | `autoblock.sh:65–124` 在規則確定前推進 offset，違規、日誌、規則與 proc 更新缺少共同交易及鎖。`cleanup.sh:53–70` 規則刪除失敗可被忽略，仍標記解封。`unban.sh:31–54` 無法核對一般 INPUT 規則是否由本工具建立。 | 先用純樣本與可注入的規則介面固定成功／失敗契約。驗收失敗可重試、同事件不重複累計、失敗不把規則偽報為成功、僅回退專案擁有的規則。真實規則變更、隔離 VM 驗收與核心範圍需另核准，實作前保留舊基線與快照。 |
| 2 次階段候選 | `detector.c:64–250` 每包在共享 spinlock 下線性找來源，兩張陣列未見到期回收。`logger.c:54–74` 由警報路徑開檔與同步寫入。觸發埠事件時在釋鎖後取用共享埠資料。`packet_hook.c:41–91` 未見明確的傳輸層 header／fragment 長度防護。 | 檢查 skb 邊界、事件資料快照、處理上下文與佇列成本。先驗證正確性與容量、丟事件告警，再用核准後的 Linux profile 確認瓶頸。候選的資料結構、隊列及核心行為變更留待審核。 |
| 3 次階段候選 | `tools/test_net_guard_windows.py:151–216` 帶硬編碼的遠端環境與密碼預設，且命令列傳遞秘密並組合遠端 shell 字串。`kernel/proc_interface.c:196` 與 logger 檔案的 `0644` 權限可能讓本機使用者讀到來源資訊。cron 會用腳本位置及狀態檔，部署時路徑可寫性未驗。 | Windows 可先補最小離線測試，鎖定 help 無 SSH、副作用、敏感參數與固定的安全錯誤處理；後續分離憑證與命令資料。依最小權限核對 root job、路徑與狀態檔，秘密不進命令列、Git 或 Discord。真實帳號、ACL 或 root 設定需使用者授權。 |
| 4 次階段候選 | 架構只依來源位址與流量型態，預設永久封鎖會影響共用來源。`proc` 只顯示有限名單，重啟後規則與平面狀態的恢復沒有實證。 | 先界定展示的保護面與有標記的正常對照，再量誤判、偵測率與有效封鎖分別的分母。選定 N6 前先修正 CLI 的失敗指示、誤封鎖恢復及狀態一致性。 |

效能候選還包括多次 fork `awk`／`iptables`、全檔重寫，以及 cron 排程導致的反應延遲。這是讀碼推論，沒有性能數字。N2 應分段記錄偵測、事件落地、判斷與規則生效時間，分開 offered、processed、通過與丟棄，並觀察 CPU、RAM、連續運行、日誌輪替及復原。停止條件包含資源超限、非實驗網路流量或規則回復失敗。任何 VM 效能結論只適用於記錄的拓樸與資源。

## N1 最小路線與人工決策

1. 目前 Windows 可先補離線 CLI 參數與安全輸入回歸。驗收不呼叫 SSH/SCP、不執行專案模組或改規則，並保存退出碼。這是獨立的小項候選，等待選定 N1 範圍。
2. Windows 11 上由使用者提供 Linux VM 與專用 SSH 後，先核對主機識別、kernel 與匹配的 headers、C 編譯器、make/Kbuild、iptables 實際後端、proc、POSIX shell 與 cron。核對模組能否簽署及載入、SSH/SCP 的測試帳號，以及最小管控權限。若需封包擷取，僅在合成資料與隔離 VM 內使用核准的介面和工具。需有 snapshot、管理連線與試驗網段分離、分離測試輸入端與規則還原檢查。
3. N2 先評估未啟用與基線的量測方式。N5／N4 優先處理已確認的規則一致性、核心事件安全及可重現風險。N3 只選已由驗收證據支持的防禦改良，N6 延後至操作語義穩定。新增防禦、架構或測量基準變更均另核准。

本輪無 SSH、root、VM 建置、實際網路測試、效能量測或產品改動。下一個人工決策為選定 Windows 離線項目，Linux 階段另等使用者提供 VM 和 SSH 後再確認權限與範圍。
