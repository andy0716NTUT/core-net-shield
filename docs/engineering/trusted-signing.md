# Kernel Module Trusted Signing：可行性與唯讀證據

2026-12-03，Asia/Taipei。工作項目 **TS1**；簽章不再只是一般 BLOCKED 註記。
**Ubuntu/MOK 機制具備條件；目前 Azure VM 的實際註冊及載入仍未驗收。**

## 官方依據與可行性

Microsoft 明確將「自行簽署 DKMS 模組並註冊 MOK」列為維持 Secure Boot 的
方式；文中預先受信任的 Azure Lustre 簽章不等於 NetGuard 可使用 Microsoft
私鑰或自動取得相同信任。[Microsoft：DKMS 與 Secure Boot](https://learn.microsoft.com/en-us/azure/azure-managed-lustre/client-secure-boot)。

Ubuntu 提供 shim/MokManager；公用 MOK 經開機前人工確認後可供模組簽章。
module-only EKU 限制金鑰用途，不能把一般開機組件信任與模組信任混為一談。
[Ubuntu：UEFI Secure Boot](https://documentation.ubuntu.com/security/security-features/platform-protections/secure-boot/)。

Linux 的 `scripts/sign-file` 可簽模組，但簽章存在和 `modinfo` 顯示 signer
不代表核心信任或驗簽成功；簽完不可 strip／改動 payload。
[Linux：module signing](https://docs.kernel.org/admin-guide/module-signing.html)。

Azure 另有正式的自訂 UEFI key image 路線，但文件要求 Compute Gallery／
image resources 與 REST API。它不是對目前 Marketplace VM 直接匯入 MOK 的
證明，也超出本專案禁止新增 Azure 資源的範圍，**DEFERRED、不執行**。
[Microsoft：custom UEFI keys](https://learn.microsoft.com/en-us/azure/virtual-machines/trusted-launch-secure-boot-custom-uefi)。

## 兩台既有 VM 的唯讀觀察

有效 run：Server `20261203T143936Z-850c59de98be`、Client
`20261203T143937Z-fe935118318a`，公開摘要見 `results/processed/`。
較早 probe 只讀到 config 前段，已保留並以這兩個完整 config run 取代其配置結論。

| 項目 | 兩台一致觀察 |
|---|---|
| Kernel / arch | 7.0.0-1020-azure / x86_64 |
| Boot | UEFI + efivarfs，Boot entry 指向 Ubuntu shimx64.efi |
| Boot binaries | shimx64.efi、grubx64.efi、mmx64.efi 存在 |
| shim-signed / mokutil | 1.58+15.8-0ubuntu1 / 0.6.0-2build3 |
| Secure Boot / lockdown | enabled / integrity |
| Signature enforcement | runtime sig_enforce=Y；CONFIG_MODULE_SIG_FORCE 未設，不構成允許未簽載入 |
| Config | MODULE_SIG=y、SHA512=y、LOAD_UEFI_KEYS=y、MACHINE/PLATFORM/SECONDARY trusted keyrings=y |
| .builtin_trusted_keys | 5 個 entries，Canonical／build keys |
| .secondary_trusted_keys | 2 個連結，指向 builtin 與 machine |
| .machine | 1 個 Canonical Master CA；enrolled MOK output 未見 NetGuard |
| .platform | 3 個 Microsoft／Azure public trust entries |
| MOK pending import/delete | 都為空；本輪未提出任何變更要求 |
| 工具 | keyutils、openssl、matching headers 的 sign-file 已存在 |
| modules_disabled / NetGuard | 0 / 未載入 |

另外唯讀檢查原始及新 .ko：signer／sig_key／sig_hashalgo 都為空、沒有 appended
signature trailer，vermagic 與目前 Kernel 匹配。Run 分別為
`20261203T150406Z-b51c2a71d299`、`20261203T150407Z-f36ef3c0698b`。
最後 proc 標籤整理後的 .ko 另以 `20261203T151455Z-cd1080d5d7ac`
核對，signature metadata 仍空、trailer 不存在、未載入。
它們是 metadata 觀察 PASS，不是 trusted loading PASS；沒有嘗試載入。

公用憑證與 keyring serial／EFI device UUID 等完整原文只存 ignored local raw，
沒有讀取私鑰、建立金鑰、寫 efivars、匯入 MOK、改 boot order、重開機、載入
模組或改 Portal。Blacklist 列表超過 probe 輸出上限；只採 kernel header
回報的 454 entries count，不宣稱逐一完整比對了 revoked certs。

## 判定與後續

- **TS1.a PASS**：官方機制及目前映像／Kernel 的必要讀取條件確認。
- **TS1.b READY_FOR_OPERATOR_REVIEW**：一次性 SOP 已備妥，見
  `trusted-signing-sop.md`。尚未產生簽章私鑰或公用 NetGuard certificate。
- **TS1.c BLOCKED / 人工前置**：Azure 實際開機前 MokManager 可用的控制台
  尚未驗證。Azure Serial Console 的 OS／GRUB 支援不能直接證明可操作
  MokManager；沒有證據前不承諾重開機即可註冊。
- **TS1.d PENDING**：註冊後 keyring fingerprint 核對、已簽 .ko 驗簽、受控
  load/unload、正常流量及 rollback。不得以 MOK 列表／編譯替代 runtime PASS。

重建採每個 Kernel ABI／Git source 的新 artifact，build→最終處理→簽章→
雜湊→metadata→trusted runtime acceptance。私鑰固定在 repository 外的受控
位置，不能進 Git、release tar、raw experiment export 或 SCP 複製。
信任已建立且指紋未變時，後續版本只重建及簽署，不需每版重新註冊 MOK。
TS1 受阻不停止 SQLite policy/rule manager、故障注入與其他離線工作。
