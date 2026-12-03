# 一次性 Trusted Signing 操作 SOP（人工，尚未執行）

這是供使用者審閱的操作規格。**本輪只做唯讀盤點，以下建立／註冊／重開機／
Portal／載入步驟均未執行，不能由 Automation 自行啟動。** 第一台僅規劃 VM01。

## 0. 執行前必須具備

核對 SSH alias 與 trusted host key；保存現有環境、Kernel ABI、Secure Boot、
MOK/keyring 指紋與 recovery 方法。確認 Azure 可用的**開機前**人工控制台確實
可看見／操作 MokManager；不能只因 OS Serial Console 可登入就認定成功。
參考 [Azure GRUB/Serial Console 文件](https://learn.microsoft.com/en-us/troubleshoot/azure/virtual-machines/linux/serial-console-grub-proactive-configuration)，
該文件不構成 MokManager 支援保證。

若這項前置無法完成，停在此處，先詢問 Azure 支援／確認現有平台支援方式；
不排入 MOK import、不改 GRUB、boot order、不重開機。需要 Gallery/new VM
的 custom UEFI image 路線超出現有資源授權，另列 DEFERRED。

## 1. 使用者建立專用 signing identity

由操作者在確認的 Linux signing host 執行；以下路徑是**規劃位置**，不是已存在的金鑰。
保存位置在 repo、release、GitHub 與一般實驗匯出範圍之外：

```sh
sudo install -d -m 0700 /var/lib/netguard-signing
sudo openssl req -new -x509 -newkey rsa:4096 -sha512 -days 365 \
  -subj '/CN=NetGuard Module Signing/' \
  -addext 'basicConstraints=critical,CA:FALSE' \
  -addext 'keyUsage=critical,digitalSignature' \
  -addext 'extendedKeyUsage=codeSigning,1.3.6.1.4.1.2312.16.1.2' \
  -keyout /var/lib/netguard-signing/NetGuard.priv \
  -out /var/lib/netguard-signing/NetGuard.pem
sudo chmod 0600 /var/lib/netguard-signing/NetGuard.priv
sudo openssl x509 -in /var/lib/netguard-signing/NetGuard.pem -outform DER \
  -out /var/lib/netguard-signing/NetGuard.der
sudo openssl x509 -in /var/lib/netguard-signing/NetGuard.pem -noout -fingerprint -sha256
```

OpenSSL 互動輸入加密 passphrase，不使用 `-nodes`、命令列密碼或 Git secrets。
私鑰留在該 host；只可比較／傳遞 DER 公用 certificate 與 fingerprint。
記錄用途、到期時間、備份／撤銷責任，限制簽署 NetGuard reviewed artifacts。
這些命令採 Ubuntu module-only EKU 及本機 Kernel SHA512 能力；真正生成後仍
須檢查 public cert extensions。[Ubuntu 依據](https://documentation.ubuntu.com/security/security-features/platform-protections/secure-boot/)。

## 2. 操作者提出註冊並完成一次性開機窗口

先用 `sudo mokutil --test-key /var/lib/netguard-signing/NetGuard.der` 檢查。
確認尚未註冊且控制台／回復窗口已就緒時，由使用者執行：

```sh
sudo mokutil --import /var/lib/netguard-signing/NetGuard.der
sudo mokutil --list-new
```

自行在互動提示輸入一次性 MOK password，不能寫入腳本、命令列或交給 agent。
`--import` 是排入請求，**尚未建立核心信任**。
[mokutil 官方套件手冊](https://manpages.ubuntu.com/manpages/noble/man1/mokutil.1.html)。

使用者在明確安排的維護窗口重開機／執行所需 Azure Portal 操作；選 Enroll MOK、
檢查 certificate fingerprint、確認公用金鑰並輸入一次性密碼。只做該金鑰註冊，
不要選 disable-validation、reset MOK 或變更 Secure Boot。
如 MokManager 無法操作，停止並保存失敗狀態，不連續重開機；正常回 OS 後
由使用者決定是否撤銷**該 pending request**（`mokutil --revoke-import`），
不重置整個 MOK database、不移除 Canonical／Microsoft trust。

## 3. 先驗證信任，再做受控 NetGuard 載入

再次執行唯讀 inventory，比較前後：Secure Boot enabled、lockdown integrity、
sig_enforce Y、無待註冊請求，`mokutil --test-key` 成功，.machine／secondary
可見預期公用憑證。若 fingerprint 不符或沒有進入核心可用信任，停止。

簽署前先完成 build 及任何 strip／debug 處理；在新的 release run 複製 `.ko`
作為待簽 artifact，不改寫已保存的 unsigned build。sign-file 使用：

```text
/lib/modules/<exact-kernel>/build/scripts/sign-file sha512 \
  /var/lib/netguard-signing/NetGuard.priv \
  /var/lib/netguard-signing/NetGuard.der <new-release>/net_guard.ko
```

加密私鑰需要 KBUILD_SIGN_PIN；由操作者透過隱藏互動輸入後短暫提供給
sign-file 環境，立即 unset；不寫值進 argv、檔案、日誌或 Automation。
記錄 unsigned/signed SHA256、cert SHA256、source/config hash、Kernel/vermagic、
`modinfo -F signer`／`sig_key`／`sig_hashalgo`。metadata 不等於簽章驗證成功。
簽完禁止再改內容。[Linux signing 依據](https://docs.kernel.org/admin-guide/module-signing.html)。

最後才按另行確認的安全驗收規格 load/unload：現有 SSH 連線保持、另有可用
recovery 通道、先 detect-only、規則服務不自動封鎖、短時間正常流量、停止條件。
保存核心實際接受／拒絕訊息與 loaded state；失敗不可標成 PASS。
本 SOP 不授權 Automation 自行重開機、Portal 變更或尚未驗收的載入。

## 4. 後續重建與輪替

每個新 Git/source 或 Kernel ABI 產生獨立 run，重跑必要回歸、精確 Headers
編譯、簽章、完整性與可信載入驗收。保持相同已核對的 signing identity 時，
不重做 MOK enrollment。金鑰到期／外洩或需輪替時，先建立新信任、驗證新
artifact，再由操作者撤銷特定舊金鑰；不刪除平台 trust。DKMS 自動重建可另評估，
但安裝 DKMS 本身不會免除 MOK 註冊，這一階段不自行安裝。
