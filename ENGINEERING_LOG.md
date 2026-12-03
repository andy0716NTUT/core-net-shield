# NetGuard Engineering Log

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
