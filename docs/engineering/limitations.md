# 已知限制與未完成驗收

- **BLOCKED**：兩台 Azure VM 強制可信模組簽章，無可用可信 signing path。
  未載入 net_guard，沒有 Kernel runtime、實際偵測、實際封鎖、卸載驗收或
  NetGuard on/off 性能比較。不得停用 Secure Boot 或改信任政策來通過測試。
- **DEFERRED**：既有 WSL 沒有 matching Kernel Headers；可作離線 C/Python
  驗證，不是隔離網路環境。沒有封閉無出口拓樸，不做異常／高負載流量測試。
- **OPEN**：Legacy shell offset/狀態交易、刪除失敗、規則所有權與 SSH
  管理來源保護，尚未修補。兩台未部署自動封鎖 cron，下一輪優先處理。
- 固定窗警報有窗邊界盲點；TCP/UDP 共用埠集合；來源 IP 不等於使用者；
  高封包數不等於攻擊。沒有誤判率、真實 detector recall 或阻擋率證據。
- Source table 仍為線性鎖內查找；256 slots/表；60 秒 lazy reuse。沒有
  profiling、吞吐量、CPU/RAM 成本或同條件優化數字，不能宣稱性能提升。
- Event queue 128 筆，有 dropped/write_errors counters；不是可靠傳輸；
  worker 無寫檔重試與持久 checkpoint，沒有 fsync。runtime workers、故障
  注入、併發 producer/unload 與 I/O 永久卡住情境未驗收。
- fragments 全部略過；無 IPv6、重組、checksum 或應用層偵測。NF_ACCEPT
  不代表封包通過後續防火牆；proc mirror 不代表 iptables 已生效。
- Kernel 編譯的 BTF 因缺少 vmlinux/pahole 被略過；模組 .ko 已建立，
  警告留存。這不代表動態核心分析或模組載入已成功。
- UI/Dashboard、完整 CLI 重建、交易式規則服務、完整卸載回退、最終
  書審報告尚未完成，不以規劃文件冒充可用功能。
- 官方 Automation 已建立、讀回；未來實際觸發仍未觀察。需桌面與電腦
  運作，不保證額度恢復；鎖限制同一 Windows 工作區的有效開發者，不能
  當作跨機器／跨 Windows+WSL 的分散式鎖。
