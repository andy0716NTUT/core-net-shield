# NetGuard / Core Net Shield

Linux IPv4 流量異常監控與使用者空間防火牆管理工程專案。
開發分支：`codex/netguard-engineering-v2`。目前為 **V2 開發中**，尚未完成防禦系統驗收。

實際流程：`init_net PRE_ROUTING → 有界 IPv4 解析 → 固定時間窗偵測 →
128 筆背景事件佇列 → alert.log + event_id → SQLite ledger/outbox →
專用 NETGUARD_V2 Chain → iptables INPUT`。
Hook 一律回傳 `NF_ACCEPT`；偵測、事件寫入、規則建立與實際阻擋是不同階段。
來源高封包數或多目的埠活動是啟發式訊號，不能直接認定惡意行為。

## 已驗證的範圍

- 原始版本與目前 V2 Kernel Module 均在 Ubuntu 24.04 / Azure Kernel
  `7.0.0-1020-azure` 完成 `W=1` 單工作編譯。
- 正式 decoder、偵測時間窗、FIFO 佇列有離線 C ASan/UBSan 測試。
- Windows 與 WSL 有 SSH 安全輸入、Host Key 失敗及程序互斥回歸。
- 兩台專用 VM 已完成可信 Host Key 核對及最小初始化。
- 低負載跨區正常連線 pilot 與原始／修補版本建置證據見
  [驗證結果](docs/engineering/benchmark-results.md) 及 `results/processed/`。

指定 VM 啟用 Secure Boot、integrity lockdown 與強制模組簽章。
尚無可信的模組簽章途徑，**未載入模組**；封包偵測、實際阻擋、
啟用前後性能與模組生命周期驗收仍為 BLOCKED／DEFERRED。
V2 規則交易、事件去重、失敗復原、專用 chain 與管理來源保護已有離線／mock
驗證；真實 iptables 相容性及 rollout 仍未驗收，未安裝 cron 或啟動自動封鎖。
`status` 只讀取已核對 schema/config identity 的本機 SQLite state，明示不等於即時
firewall 或實際封鎖狀態。

Trusted Signing 已另列 TS1：官方機制與兩台 UEFI/shim/MOK/keyrings 唯讀盤點
完成，一次性人工 SOP 已備妥。沒有建立 signing key、註冊 MOK、重開機或改 Portal。

## 安全預檢與離線驗證

Windows（SSH aliases 與可信 Host Key 先按本機配置完成）：

```powershell
python tools/test_net_guard_windows.py --host netguard-server
python tools/test_net_guard_windows.py --host netguard-client
python tools/initialize_remote.py --host netguard-server
python tools/run_offline_checks.py
```

V2 policy 的合成資料範例（detect-only，不執行防火牆）：

```powershell
python tools/netguard_policy.py --config config/policy.example.json --state-dir .netguard-local/policy-demo ingest --alerts tests/fixtures/policy-events.jsonl
python tools/netguard_policy.py --config config/policy.example.json --state-dir .netguard-local/policy-demo status
python tools/run_policy_checks.py
```

政策／簽章盤點程式改動時用 run_policy_checks，不重跑未改動的 C sanitizer 或
網路 pilot。舊 shell 命令部分退休，四個入口統一使用新 SQLite engine，見規則文件。

Linux 一般帳號（不需要 root，無網路流量）：

```sh
python3 tools/run_offline_checks.py
```

Linux GCC 可用時會編譯三個正式共用 C helper 的 sanitizer 測試；Windows
沒有 Linux GCC 時會明確記錄 DEFERRED。Run ID 不覆寫，管理 inventory、
完整 raw logs 與鎖檔僅保存在 Git 忽略的 `.netguard-local/`；Git 保存去識別
摘要、來源雜湊及重現工具。

舊版 Windows 遠端整合 harness 已退休，`--sudo-password` 不再支援。
新工具僅做唯讀盤點，不會清空遠端 log/db，也不會動防火牆。

## 工程文件

- [目前進度](PROGRESS.md)、[工程紀錄](ENGINEERING_LOG.md)、[V2 授權計畫](NETGUARD_ENGINEERING_PLAN.md)
- [實際架構](docs/engineering/system-architecture.md)、[威脅模型](docs/engineering/threat-model.md)、[能力矩陣](docs/engineering/defense-capabilities.md)
- [環境與初始化](docs/engineering/environment-validation.md)、[部署步驟](docs/engineering/deployment-guide.md)、[唯讀管理 Runbook](docs/engineering/readonly-management.md)
- [安全稽核](docs/engineering/security-audit.md)、[限制](docs/engineering/limitations.md)、[隔離 iptables 驗證規格](docs/engineering/isolated-iptables-validation.md)
- [受控 rollout preflight](docs/engineering/controlled-rollout-preflight.md)：未執行的准入、停損與 owned-only 回退交接邊界
- [Trusted Signing 可行性](docs/engineering/trusted-signing.md)、[人工 SOP](docs/engineering/trusted-signing-sop.md)
- [規則生命週期與故障驗收](docs/engineering/rule-lifecycle.md)
- [官方排程與程序鎖](docs/engineering/scheduling.md)、[原始 N0 稽核](docs/engineering/baseline-audit.md)

`kernel/` 是核心模組；`scripts/` 是 V2 CLI 委派入口；`netguard/` 是 policy/rule engine；
`tools/` 是有界預檢／建置／驗證工具；`tests/` 為離線回歸。
舊版操作流程可由原始基線 `d83a4c4` 查閱，不應當作 V2 已驗收的部署手冊。
