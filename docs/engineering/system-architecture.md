# 實際架構（V2 開發中）

```mermaid
flowchart TD
    A[IPv4 ingress in init_net] --> B[PRE_ROUTING hook]
    B --> C[skb_header_pointer copies at most 80 header bytes]
    C --> D{IPv4 and transport boundaries valid?}
    D -- no or fragment --> Z[NF_ACCEPT]
    D -- yes --> E[Bounded source tables: 256 per detector]
    E --> F[Fixed-window heuristic detection]
    F --> G[Snapshot alert data under spinlock]
    G --> H[128-entry static event queue]
    H --> I[Ordered workqueue in process context]
    I --> J[Append alert.log]
    F --> Z
    J --> K[Strict event parser and source protection]
    K --> M[SQLite ledger + desired state + cursor + audit]
    M --> L[Verified owned NETGUARD_V2 rules and INPUT jump]
    L --> N[Local-host ingress filtering]
```

Parser 接受 IPv4 TCP/UDP/ICMP；檢查 version、IHL、total length、TCP doff、
UDP length、ICMP 最小標頭。首片／後續 fragments、未知協定與解析失敗均略過
偵測並放行；沒有新增重組、IPv6、checksum 或應用層檢測。
資料讀取不假設 transport_header 已在 PRE_ROUTING 設定，並支援
`skb_header_pointer` 對 nonlinear skb 的安全複製；此 adapter 的實際 skb
路徑仍待 Kernel runtime 驗收，離線只驗證共用 decoder。

Port 與 rate 各有一張最多 256 來源的陣列。每次新來源查找可重用閒置至少
60 秒的槽位，沒有背景 GC；查找仍為鎖內線性掃描，未做性能改善宣稱。
表滿時不驅逐活躍來源，累計 source capacity misses（同一封包可能在兩表
各記一次，因此該值是追蹤失敗次數，不能當作獨立封包數）。

事件資料在來源鎖內複製至呼叫者堆疊，之後僅複製已格式化文字入 FIFO。
檔案開啟與寫入只在 ordered workqueue 執行，最多每批 128 筆；
佇列滿時丟棄新事件並計數。這是有界非同步傳輸，不是可靠持久訊息佇列。
寫檔失敗與 short write 計數，不重試，沒有 fsync／斷電保證。
檔案使用 O_NOFOLLOW，建立權限 0600；不會自動變更既有檔案權限。

模組 init：logger 的檔案預檢與 worker → detector → hook → proc。
失敗沿既有反向路徑清理。exit：移除 proc → 解除 hook → detector exit →
drain/destroy 專用 workqueue。停止 producer 後才 drain，避免釋放仍被使用
的 worker；檔案系統永久卡住仍可能影響 unload，未聲稱已消除所有阻塞。
workqueue 設計依據 [Linux 官方文件](https://docs.kernel.org/core-api/workqueue.html)。

`/proc/net_guard` 保留的舊 sync entries 明確標示為未驗證 metadata；V2 policy
不再寫該 mirror。CLI 查 SQLite 的 desired／最後 verified rule state，真正
規則與阻擋仍須防火牆及受控連線驗證。警報是每次 module load UUID＋序號的
event_id；cursor 與待套用意圖以 SQL transaction 保存，詳見 rule-lifecycle。
Hook 綁定 init_net，不保證其他 namespace 的流量受到
觀察；INPUT 也不等於 FORWARD 或全主機所有流量。

policy/rule manager 已實作並有離線／mock 證據；本地 no-egress pair 的真實 nft/legacy
規則與 TCP 行為、detach/uninstall 已驗收。producer runtime 與 host rollout 尚未驗收。
受控 Web API、Dashboard 尚未實作，不能畫入已完成資料路徑。
