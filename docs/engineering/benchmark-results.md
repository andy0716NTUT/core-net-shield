# 已取得的驗證結果

2026-12-03。以下都是實際 run；沒有將未載入模組的結果列成防禦 PASS。

## Kernel 建置

| Run ID | 來源 | 結果 |
|---|---|---|
| 20261203T135424Z-d7658a756960 | 原始 d83a4c4 | PASS：Azure 7.0.0-1020-azure、GCC13、W=1、j1，產生 .ko |
| 20261203T135558Z-8da57403a335 | IPv4 parser 修補中間版本 | PASS：相同主機，明確 GCC13，source tar SHA256 核對 |
| 20261203T135910Z-839fd30a8cc4 | parser + fixed windows + bounded async events | PASS：相同 Kernel、Headers、GCC13、W=1、j1 |
| 20261203T140903Z-0006c09d8583 | 2.0.0-dev，含 64-bit 偵測計數器 | PASS：新 Run、source hash、相同建置條件 |

| 20261203T141337Z-bd851514de1e | 最終版本，另將共享時間窗取時移入鎖內避免 CPU 等待造成倒序 | PASS：source hash 核對、W=1、j1 |

所有建置都未載入模組。BTF 缺少 vmlinux/pahole 的警告留存；第一個 baseline 的
compiler executable 名稱與 Kernel 記錄不同，但 GCC package/version 相同。
沒有把這些 compile run 作為防禦性能比較。

## 離線正確性與可靠性

`20261203T135902Z-9823ce6b3c9b`：Python 7 項回歸、三個 C helper 的
sanitizer build/run、初始化 shell syntax 和 check-only **全部 PASS**。
涵蓋 decoder 的 100 個邊界案例及 20,000 次有界資料變異、slow traffic 不跨窗
累積、精確窗邊界／飽和計數、重複警報抑制、FIFO 128 筆滿載拒絕與回繞。
這是 user-space 共用程式的證據；Kernel 動態併發／skb／I/O failure 未驗收。

Windows `20261203T134423Z-6ac4d68cf0df`：7 項 Python PASS；C sanitizer
因無 Linux GCC 明確 DEFERRED。後續 source/文件變動不改寫這些歷史 run。

## 正常跨區連線（NetGuard off）

| 方向 | 樣本／成功 | TCP connect mean / median | sample SD | range |
|---|---|---|---|---|
| Client → Server | 5 / 5 | 101.397 / 101.284 ms | 0.512 ms | 100.976–102.232 ms |
| Server → Client | 5 / 5 | 101.861 / 101.657 ms | 0.727 ms | 101.260–103.125 ms |

Run：`20261203T140018Z-16b9d787b2cf` 與 `20261203T140224Z-cbde4ec682d6`。
每次間隔 2 秒，所有 SSH banner 驗證成功。5 筆樣本不足以報 P95/P99；
這不是精確 RTT、長期可用性或啟用 NetGuard 的正常流量影響評估。
第一個 pilot 缺工具 hash/Git SHA，探索性使用，不能補造為正式可追溯實驗。

公開數值、source hashes 及 local raw SHA256 位於各 Run 的
`results/processed/<run-id>/summary.json`。完整 raw 留在
`.netguard-local/results/<run-id>/`。原始證據不覆寫；重跑使用新 Run ID。

## 未取得的結果

模組載入／卸載、偵測事件、規則生效、實際阻擋、誤判率、CPU/RAM overhead、
PPS、T0–T6 latency、優化前後性能與長時間穩定性：BLOCKED／DEFERRED。
未曾執行 Azure DoS／洪泛／耗盡或對外部目標測試。
