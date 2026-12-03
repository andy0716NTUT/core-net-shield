# 指定環境與初始化驗證

2026-12-03，Asia/Taipei。完整 inventory 及身份證據留在本機
`.netguard-local/`；公開摘要使用 aliases，沒有管理 IP、私鑰路徑或帳號輸出。

| 項目 | netguard-server（VM01） | netguard-client（VM02） |
|---|---|---|
| 角色／Region | 編譯及後續受控部署；Japan East | 正常連線端；Australia East |
| OS | Ubuntu 24.04 | Ubuntu 24.04 |
| Kernel／arch | 7.0.0-1020-azure / x86_64 | 7.0.0-1020-azure / x86_64 |
| vCPU／可用核心記憶體總量 | 2 / 856048 KiB | 2 / 857056 KiB |
| VM nominal memory | 1 GiB（Portal） | 未以此表代替 inventory；見可用核心記憶體 |
| Headers | 精確匹配版本，既有 | 精確匹配版本，既有 |
| 工具 | 新安裝 GCC13、Make；既有 Python3、Git、iptables、nft、mokutil | Python3、Git、iptables、nft、mokutil 既有；不需要 GCC/Make |
| SSH | strict key verification PASS | strict key verification PASS |
| Secure Boot／lockdown／sig_enforce | enabled / integrity / Y | enabled / integrity / Y |
| net_guard | 未載入 | 未載入 |
| workspace | 使用者擁有的 ~/netguard-work | 使用者擁有的 ~/netguard-work |

Portal 已登入的 Azure 管理通道在各 VM 執行唯讀命令：hostname、
讀 `/etc/ssh/ssh_host_ed25519_key.pub` 及計算 SHA256 fingerprint。
核對 VM 資源與名稱後，將公用金鑰追加至 Windows existing known_hosts。
保留舊項目，不關閉 StrictHostKeyChecking；未讀取任何私鑰。

盤點包括 OS、CPU、記憶體、磁碟、網卡／路由、kernel build path、工具版本、
Secure Boot 與 module restrictions。網卡／路由原文及 public/private IP
僅在本機保存；不假設跨區 private IP 相通。既有測試帳號 sudo 權限可用，
沒有建立帳號或修改 sudoers。Linux build 使用一般帳號。

初始化前兩台都沒有 GCC/Make。VM01 只從既有 Ubuntu apt 來源安裝缺少的
gcc/make 及必要依賴；未執行 upgrade。VM02 已有 Python，沒有安裝套件。
VM01 重跑 apply 通過，沒有再次執行 apt。完整套件輸出在本機 initialization
run 中保留。起初 Windows text stdin 將 LF 轉 CRLF，導致兩次 check-only
失敗；改用 binary stdin 後預檢、apply 及重跑成功。失敗 run 未覆寫，且都
在 set -eu 階段停止，沒有進入修改操作。

原始與修補模組在同一 VM01 Kernel/Headers 上編譯成功；BTF 缺失警告保留。
執行中的 Kernel 使用 GCC13，後續建置明確選同一編譯器。沒有重開機、
modprobe/insmod、cron/service 安裝或防火牆變更。

本機 WSL distro label 為 Ubuntu-22.04，但實際 `/etc/os-release` 為 Ubuntu
24.04.3；Kernel 為 6.6.87.2-microsoft-standard-WSL2，x86_64、GCC13、
一般 uid 1000。沒有 matching WSL build headers，所以只做離線 sanitizer。
不把它當作無外網隔離拓樸。

公開環境證據：

- Server：`results/processed/20261203T140121Z-5ded6e4914fa/summary.json`
- Client：`results/processed/20261203T140122Z-b88d20dbdbd0/summary.json`
- 初始化 SOP：`scripts/initialize_host.sh`；Windows dispatcher：`tools/initialize_remote.py`

兩台正常跨區 TCP/SSH pilot 已完成，詳見 benchmark-results。沒有額外 Azure
資源、Peering、VPN、Bastion、NSG 擴張或費用／訂閱設定變更。Portal 顯示兩台
持續 running；未讀到即時帳務數據，不能推估剩餘免費額度。未停止或刪除 VM。
