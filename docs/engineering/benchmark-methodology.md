# 量測方法與證據界限

正式比較保留三種條件：NetGuard off、原始 `d83a4c4`、改善版本。
固定主機／架構、Kernel、Headers、compiler、拓樸、輸入、時間、背景負載、
設定與 source hash。目前只完成 **off 的正常連線 pilot** 與 build correctness；
由於沒有可信 module signing path，另兩種運行條件 BLOCKED。

`tools/normal_connection_pilot.py` 只對另一台使用者專用 VM 的既有 SSH port
做 5 次普通 TCP connect + 最多 256 bytes banner read，間隔 2 秒、socket
timeout 3 秒，SSH dispatcher timeout 50 秒。沒有登入嘗試、異常封包或負載
產生器；不開新 port、不改 NSG。每次關閉 socket，工具完成後無常駐程序。

`connect_ns` 是同一來源 VM 的 monotonic clock 測得 TCP 連線建立耗時，
包含來源排程和網路路徑，不能直接稱為精確網路 RTT。`elapsed_ns` 還包含
banner read，兩者分開。不同主機 UTC 時間不拿來相減。5 samples 只報 mean、
median、sample SD、range，不報 P95/P99 或信賴區間／顯著性結論。

每個 run 用 UTC timestamp + random ID，local raw 與 public summary 以
exclusive create 保存。Git 在 dirty-tree 執行時記錄基礎 SHA 與 source hashes，
不可把基礎 SHA 說成所有未提交程式已存在於該 commit。第一個 pilot 在 metadata
增補前執行，缺當時 tool hash／Git SHA，僅作探索基線；原始數據保留，沒有
補造來源證據。後續工具已記錄這兩欄。

`tools/run_offline_checks.py` 的耗時只用於驗證工具執行，不是封包吞吐量或
防禦反應延遲。三個共用 C helper 以 ASan+UBSan 與 -Wall/-Wextra/-Werror
執行，仍不能代替實際 skb、softirq、多 CPU、workqueue 或模組卸載驗證。

正式防禦驗收後須分別量：offered/observed/processed、通過與丟棄計數、
事件 produced/queued/written/dropped/write_error、規則成功／失敗、正常
連線成功率、CPU/RAM 與 Kernel memory。現在沒有這些整體性能數據。

反應時間 T0–T6 需在同主機 monotonic clock 分段，不能以 queued/written
替代規則生效或實際阻擋。寫成功不表示 fsync，counter 不構成可靠訊息保證。
跨區異機型 pilot 也不適合推論核心優化性能。
