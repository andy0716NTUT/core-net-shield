# 安全與可靠性修補紀錄

2026-12-03；延續 N0，只針對實際程式確認問題，沒有宣稱完整安全驗收。2026-12-06
另建立以現行實作為準的 [`threat-model.md`](threat-model.md)，明確區分不可信
packet/log/state 輸入、trusted deployment assumptions 與尚未完成的 real-adapter/runtime
驗收；本表的 evidence 範圍不因此擴張。

| 問題與風險 | 發生條件／影響 | 本輪處理與證據 | 剩餘限制 |
|---|---|---|---|
| 高：遠端測試密碼及 shell 插值 | 舊 harness 的密碼 argv 可外洩；路徑／測試參數進入 shell；清空 live log/db | 退休 mutating harness，固定 aliases + 固定命令 + stdin；去掉密碼參數；唯讀 inventory；7 項 Python 回歸含 lock PASS | 舊版 CLI API 刻意不相容，整合規則驗收尚未重建 |
| 高：未驗證的 skb 讀取 | 截短、IPv4 options、fragment 或 transport offset 未設定，可讀錯／越界 | 使用有界 prefix 與共用 decoder；C sanitizer PASS；Azure Kernel 編譯 PASS | 真實 nonlinear skb、checksum 與 Kernel 動態分析未驗證 |
| 高：softirq 路徑執行檔案 I/O | 警報從 ingress hook 直接 filp_open/kernel_write，可能睡眠或卡住封包路徑 | FIFO + ordered worker，producer 無檔案 I/O；來源快照在鎖內完成；FIFO sanitizer／模組編譯 PASS | worker I/O 失敗不重試，沒有 fsync，runtime unload／故障注入 DEFERRED |
| 中：共享埠資料解鎖後被讀取／重置 | 多 CPU 同來源警報可在解鎖後競爭 | 呼叫者快照及 once-per-window suppression，移除解鎖後共享資料存取 | 靜態邏輯及編譯證據，Kernel 併發驗收 DEFERRED |
| 中：低速封包跨窗累積 | 舊 rate 邏輯超過一秒才看全部 count，長時間慢速可誤報 | 先過期重置、再計目前封包；到達門檻即警報；精確邊界與慢速測試 PASS | 固定窗邊界有盲點；數量訊號不能證明惡意 |
| 中：來源狀態永久佔滿 | 不活躍來源不回收，後續來源無法追蹤 | 60 秒 lazy reuse、容量 misses counter；編譯 PASS | 線性掃描成本未 profiling，來源輪替仍可能使追蹤不足 |
| 高：規則與平面狀態不一致 | 舊 offset 提前提交、刪除失敗仍標解除、INPUT 規則所有權不足 | 新 SQLite ledger/outbox/cursor 同交易、OS lock、pending 重試與 verified state；專用 chain、source/SSH guards；離線故障／真子程序退出測試 PASS | 真實 iptables／rollout OPEN；兩台未啟用 cron；不自動遷移或刪除舊未標記規則 |

邊界：外部封包不可信；Kernel 處理後的事件仍須經政策驗證，不能直接視為
封鎖授權。log、SQLite state、執行權限與程式路徑必須由受控部署保護。
shell 入口已委派新 engine；本輪僅離線／mock 規則驗證，未啟用 VM 封鎖。

Azure Host Key 信任由已登入 Portal 的 VM Run Command 唯讀取得 **公用**
ED25519 key，再 pin 到本機 known_hosts；未關閉嚴格檢查，未讀取私鑰。
兩台既有帳號可 sudo，但本輪沒有修改 sudoers、帳號、NSG、SSH daemon
或信任政策。模組簽章強制 Y 的情況下，不嘗試載入未簽署模組。

本輪工具不含第三方 Python 依賴。未安裝 cppcheck/ShellCheck/Clang，
不得將尚未執行的掃描寫為 PASS。ASan/UBSan 只覆蓋 user-space 共用 helper，
不能代替 KASAN、lockdep 或 Kernel runtime 證據。
