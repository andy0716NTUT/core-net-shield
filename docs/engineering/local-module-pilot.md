# 本地 Kernel module pilot：待明確授權，未執行

此文件是後續可審閱的變更規格，不解除 AGENTS 的 module no-load gate。
截至 2026-12-09，兩種 iptables backend 的隔離封包／detach／uninstall 已驗收，
Kernel runtime／producer 仍未驗收；不因 userspace 測試成功而自行載入模組。

## 既有 artifact 與環境

- 只規劃使用者指定的本地 Server；不在 Azure 或另一台 VM 同時載入。
- 原 Server build run：`20261209T045347Z-b4e18d881b1f`，matching ABI
  `7.0.0-44-generic`，vermagic 與 hash 已保存；本輪 Kernel C/H/Makefile 未變更。
- `.ko` SHA-256：`d887b9050ebe2efe883ae8f63231810bccd7887b11caa73d5cc7b0cff1ddda52`。
  該 artifact 未簽章；這不是 trusted-signing acceptance。
- 先前本地觀察 `sig_enforce=N`、lockdown `none`；未關閉安全機制。Azure TS1
  的 signer/MOK/重開機前置仍維持 operator-only，不外推到本地。
- Windows VMware 唯讀 inventory 可見兩台 running VM。Tools 回傳的是另一張 NIC
  的位址；以先前 strict-SSH 取得的完整 guest interfaces evidence 比對後，已唯一映射
  Server／Client，Server 有 1 個既有 snapshot、Client 為 0。沒有建立／還原 snapshot，
  也沒有驗證還原開機；pilot 前仍需核對回復點與可用主控台。完整 inventory、VM 路徑、
  snapshot 名稱與 alternate-NIC mapping 只在 ignored `.netguard-local/`。

## 需要的決策

AGENTS 原文要求：`Do not load the module until that blocker and safe rollback are
resolved within existing authorization.`

因此須由使用者選擇維持 trusted-signing 流程（建立 identity／註冊仍為人工），或
**明確核准僅此本地 Server 的未簽署 module 短時 pilot 例外**，並確認對應的 VMware
recovery snapshot／主控台。後者不關閉 Secure Boot、lockdown 或 signature enforcement，
不允許在其狀態改變後繼續；載入未簽署外部模組可能標記 kernel taint，Kernel bug
也可能使 VM 當機。沒有明確例外和已核對回復點時，停止在預檢，不執行 insmod。

## 核准後的有界序列

1. 取得 project OS lock；核對 pinned strict SSH、VMware Server 對應、snapshot 名稱與
   可操作主控台。沒有 verified recovery 就停止，不自動還原 snapshot 或重開機。
2. 產生新 Run ID，只讀確認 exact Kernel/vermagic、modules_disabled、未載入狀態、
   sig_enforce/lockdown 與 artifact SHA-256；保護變嚴、ABI/hash 不同或未知皆停止。
   不建立 signing identity、不匯入 MOK、不改 boot/Kernel/sysctl。
3. 將已核對 artifact 複製到新 root-owned pilot directory 並再次比對 hash；確認
   `/var/log/net_guard` 與既有 alert path 非 symlink、root-controlled。只允許 append，
   不刪除或清空任何既有日誌；保存原始檔案身分／長度與 kernel taint baseline。
4. 保持原 SSH 管理連線及第二個獨立管理檢查。預先啟動最長 30 秒的獨立 unload
   watchdog；以 EXIT/INT/TERM trap 再做正常 `rmmod net_guard`。不使用 force unload。
   watchdog 只針對本次先確認不存在、再載入的 `net_guard`，不觸碰其他 modules。
5. 僅一次 `insmod`；查 `/sys/module/net_guard` 與 `/proc/net_guard`，保存退出碼與
   NetGuard kernel messages。最多一次 Client→Server 正常 TCP/SSH 連線，沒有掃描、
   flood、高 PPS 或自動封鎖。此階段只測 load/proc/正常連線，不聲稱 anomaly detection。
6. 立即正常卸載並確認 module/proc 不存在、watchdog 已回收、kernel messages 無新
   BUG/Oops、管理連線可用及 host firewall snapshots 未變。任何異常停止，不反覆
   載入、不 force、不重開機；交由使用者透過已核對的主控台處理。

短時 load/unload PASS 也不等於 producer anomaly detection、實際 blocking 或效能
PASS。Kernel hook 目前註冊在 `init_net`，不能把 userspace 的子 namespace packet
測試誤當成 Kernel hook runtime；後續 detection 另需不危及管理面的已授權拓樸。
