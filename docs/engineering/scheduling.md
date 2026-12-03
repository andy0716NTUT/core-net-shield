# 自主開發排程與互斥

2026-12-03 建立官方本機 Automation `netguard-autonomous-development`，
透過官方工具 view 及本機 automation.toml 讀回：ACTIVE、每五小時、
local、目前 NetGuard project、gpt-6.2 / high。首次工作已於目前對話立即開始。
未使用 Bridge；僅唯讀參考 IDS_APPAD 排程模式，沒有改動該專案。

Automation 欄位未提供可獨立設定的 max concurrency、catch-up 或 timezone；
以專案 OS 鎖限制有效開發程序為一個，重疊觸發立即跳過，不補跑。
每五小時屬經過時間間隔，工作紀錄用 Asia/Taipei；讀回不代表已驗證
未來排程一定觸發。桌面應用及電腦需保持運作，不保證五小時後模型額度恢復。

取得方式（在 Windows 專案根目錄）：

```powershell
python -u tools/engineering_lock.py hold --owner scheduled-development
```

保留此長駐工具 session id。只有 `ACQUIRED` 才繼續；
`SKIPPED_ACTIVE_DEVELOPMENT` 表示本次結束，不排隊、不修改進度檔。
完成 checkpoint、必要測試及 Git 同步後，對該工具 session 送 Ctrl+C。
工具啟動時使用 `exec_command` 的 `tty=true`，確保 Ctrl+C 會成為 signal。
若先前 non-PTY holder 的 stdin 已關閉，核對其輸出的 PID 與精確 command／owner
後只終止該持鎖程序，讓 OS 釋放鎖；不刪鎖檔，不終止其他 Python 程序。
工具若已死亡，必須重新取得鎖才能繼續修改。

Windows 採 msvcrt byte-range lock，Linux 採 flock，非阻塞取得；鎖由
OS 持有、程序死亡自動釋放。永不刪除／取代鎖檔來搶鎖。
`.netguard-local/engineering.lock` 及管理證據不提交 Git。
正式排程只在同一 Windows 工作區使用；不宣稱 Windows/WSL 的不同
鎖 API 或不同工作區／機器具有分散式互斥。不得從 WSL 另啟自主排程。

驗證：`python -m unittest discover -s tests -v` 的鎖測試使用獨立暫存檔，
實際啟動子程序，驗證第二程序跳過、強制終止後可取得、鎖檔仍存在。
目前開發持有正式鎖時另一次嘗試也實際回報 SKIPPED。
首次 bootstrap 僅建立鎖工具，隨即取得正式鎖後才修改其他工程檔案。

若無新證據且工程基線已驗收，轉 MAINTENANCE，不以空 commit 或
重跑相同實驗來製造進度。外部阻塞獨立記錄，不偽報 PASS。

2026-12-03 後續指示已納入 plan/AGENTS/state：TS1 信任盤點及 SOP，人工
註冊／重開機／Portal 步驟不由排程執行。規則交易與離線工作持續，不因 TS1
等待而停止。既有 automation id、五小時間隔及 ACTIVE 狀態維持，沒有建立
重複排程或 Bridge。每次仍先讀專案文件，因此不需改動排程 prompt 才能接續。
