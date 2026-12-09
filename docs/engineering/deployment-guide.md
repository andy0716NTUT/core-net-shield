# 已驗證的初始化與建置流程

2026-12-09 更新：另有使用者授權的本地 VMware staging 與 no-egress namespace
iptables-nft A–D PASS，見 [local-vm-staging.md](local-vm-staging.md)。這不改變下列 Azure
的 TS1 blocker；後續封閉 packet behavior 與 explicit owned uninstall 在 nft／legacy
皆有 PASS，但 host rollout、module loading 及 host recovery 仍未驗收。
以下「只有離線／mock」及隔離環境未備妥的敘述是先前 Azure 階段的歷史範圍。

目前驗收「測試機初始化＋模組編譯」及「V2 policy 離線／mock」。規則服務
live 安裝、start/stop/uninstall、模組載入與正式使用手冊尚未驗收。
新 CLI 的安全 detect-only 範例見 rule-lifecycle.md；TS1 人工一次性流程見
trusted-signing-sop.md，尚未執行註冊／重開機／Portal 變更。

1. 本機 Windows OpenSSH config 依使用者提供的兩台專用 VM 建立
   `netguard-server`／`netguard-client`。保留其他 Host 設定，私鑰僅由 OpenSSH 使用。
2. 從已驗證的 Azure 管理通道取得主機公用金鑰並核對 VM 名稱，再 pin 到
   existing known_hosts。未知／改變金鑰停止，不使用 StrictHostKeyChecking=no
   或 accept-new；沒有可信通道則 BLOCKED。
3. 在 Windows 專案根目錄執行唯讀預檢：

   ```powershell
   python tools/test_net_guard_windows.py --host netguard-server
   python tools/test_net_guard_windows.py --host netguard-client
   python tools/initialize_remote.py --host netguard-server
   python tools/initialize_remote.py --host netguard-client
   ```

4. 明確依已授權角色執行最小初始化：

   ```powershell
   python tools/initialize_remote.py --host netguard-server --apply
   python tools/initialize_remote.py --host netguard-client --apply
   ```

   Server 只安裝缺少的 python3/gcc/make/git/iptables，以及精確
   `linux-headers-<uname -r>`（已存在則不安裝）；Client 只需 python3。
   不假設 generic headers 可替代 Azure headers。沒有必要的 sudo 權限或
   exact package 時停止，不改 sudoers。apt update/install 分別有 180/240
   秒上限及 10 秒強制停止寬限；不做 apt upgrade，不改 Kernel／Secure Boot。
   同時建立 `~/netguard-work/releases`、`~/netguard-work/results`，umask 077。
   VM01 已實際重跑 apply 並驗證無需再次安裝套件。
5. 只在 Server 編譯，以 unique run directory 保存完整 source/build evidence：

   ```powershell
   python tools/remote_build.py --source baseline
   python tools/remote_build.py --source working-tree
   ```

   使用一般 SSH 帳號，SCP 上傳 tar、核對 SHA256、`-j1 W=1` 與 120 秒上限。
   最新工具明確使用兩台實際 Kernel 相符的 x86_64 GCC13；其他編譯器／架構
   尚未驗證。至少要求 256 MiB MemAvailable。無載入、重開機、cron 或服務。

本輪 VM 有 SecureBoot enabled、integrity lockdown、sig_enforce=Y。
沒有可信模組簽章途徑，載入步驟 BLOCKED；不自建信任、停用保護或改 Kernel。
保留新建 release directories 作為研究證據；沒有常駐遠端測試程序。

初始化回退：本輪未改 firewall、cron、service 或既有 repo，因此無需規則回退。
本次新增工具依賴是標準 Ubuntu packages，不自動 apt purge，避免影響共享依賴。
原始程式 `d83a4c4` 與獨立 build directory 保留，變更版本不覆寫舊證據。

規則所有權、管理連線 guards 與交易恢復已有 mock 證據；正式 rollout 前還需
真實 iptables 相容性、路徑權限、管理連線與回退驗收。舊 shell 的危險入口已
退休，不沿用 root cron／清空狀態方式。禁止全機 iptables flush。
已審核的隔離真實-adapter 進入條件、分段 scope、停止條件及證據格式見
[`isolated-iptables-validation.md`](isolated-iptables-validation.md)；它仍是
DEFERRED，並不授權在現有 Azure VM 或 WSL 套用規則。

若未來已有獲授權隔離環境，進入任何 live rollout 前還必須逐項完成
[`controlled-rollout-preflight.md`](controlled-rollout-preflight.md) 的 adapter、path
identity、管理復原、state identity、觀察與 owned-only rollback 閘門。它不使
detect-only 自動變成 enforce，也不授權 service/cron 或現有 VM firewall mutation。

在 live rollout 仍 DEFERRED 時，唯一可交接的管理面是 V2 SQLite state 的唯讀
查詢；操作命令、輸出信任邊界與 refusal handling 見
[`readonly-management.md`](readonly-management.md)。它不是 live firewall status。
