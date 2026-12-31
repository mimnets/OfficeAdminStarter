# অফিসের ৪৫টি পিসি থেকে ভাইরাস সরানোর নির্দেশিকা

MeshCentral, ClamAV ও ntfy দিয়ে সব পিসি স্ক্যান, পরিষ্কার ও নজরে রাখার ধাপ। তিনটিই ফ্রি ও ওপেনসোর্স। Windows-এর Microsoft Defender ওপেনসোর্স নয়, তবু চালু রাখুন, কারণ ClamAV Windows-এ ফাইল খোলার মুহূর্তে ভাইরাস আটকায় না।

তারিখ: ৩১ ডিসেম্বর ২০২৬

## এক নজরে

| ক্রম | কাজ | কোথায় | ফাইল |
|---|---|---|---|
| ধাপ ০ | MeshCentral নিরাপদ করা | সার্ভার | নেই |
| ধাপ ১ | চারটি ফাইল পাঠানো | প্রতিটি পিসি | সব |
| ধাপ ২ | পিসি পরীক্ষা | প্রতিটি পিসি | `1-PC-Check.ps1` |
| ধাপ ৩ | ভাইরাস স্ক্যান ও সরানো | প্রতিটি পিসি | `4-ClamAV-Scan.ps1` |
| ধাপ ৪ | পেনড্রাইভের ফাইল ফেরত আনা | একটি পরিষ্কার পিসি | `2-USB-Repair.ps1` |
| ধাপ ৫ | ফোনে সতর্কতা | সার্ভার ও প্রতিটি পিসি | `3-Setup-Alerts.ps1` |
| ধাপ ৬ | আবার ভাইরাস ঢোকা ঠেকানো | প্রতিটি পিসি | নেই |

ফাইলের নম্বর আর কাজের ক্রম এক নয়। **এই টেবিলের ক্রম মেনে চলুন।**

## শুরুর আগে তিনটি নিয়ম

1. **প্রথমে একটি পিসিতে সব ধাপ করুন।** ঠিক থাকলে ৫টিতে, তারপর বাকিগুলোতে। `1-PC-Check.ps1` একটি আসল Windows পিসিতে চলেছে, বাকি তিনটি এখনো চলেনি।
2. **পেনড্রাইভের কোনো শর্টকাটে ডাবল ক্লিক করবেন না।** ক্লিক করলেই ভাইরাস চালু হতে পারে।
3. **আগে পিসি, পরে পেনড্রাইভ।** উল্টো করলে পেনড্রাইভ আবার আক্রান্ত হবে।

---

## ধাপ ০: MeshCentral নিরাপদ করুন

MeshCentral হ্যাক হলে ৪৫টি পিসিই হ্যাকারের হাতে চলে যাবে। তাই এটি সবার আগে।

1. MeshCentral-এ admin হিসেবে ঢুকে **My Server** ট্যাবে ভার্সন দেখুন।
2. সার্ভারের `meshcentral-data` ফোল্ডারের কপি রাখুন।
3. ভার্সন **1.3.3-এর কম হলে আপডেট করুন**।
4. **My Users** ট্যাবে অচেনা account থাকলে বন্ধ করুন।
5. সব admin account-এ 2FA চালু করুন।
6. সম্ভব হলে সার্ভারটি শুধু VPN দিয়ে খোলার ব্যবস্থা করুন।

---

## ধাপ ১: ফাইলগুলো পিসিতে পাঠান

1. সন্দেহজনক পিসি অফিসের নেটওয়ার্ক থেকে আলাদা করুন। শুধু ইন্টারনেট চালু রাখুন, নইলে MeshCentral কাজ করবে না।
2. MeshCentral-এ পিসিটি খুলে **Files** ট্যাবে যান।
3. `C:\Program Files`-এর ভেতরে `OfficeScan` নামে ফোল্ডার বানান।
4. চারটি `.ps1` ফাইল সেখানে upload করুন।

> `C:\ProgramData`-তে ফাইল রাখবেন না। সেখানে সাধারণ ব্যবহারকারীও ফাইল রাখতে পারে, তাই ভাইরাস স্ক্রিপ্ট বদলে দিতে পারে।

**কমান্ড চালানোর নিয়ম:** MeshCentral-এ পিসি বেছে **Run Commands**, তারপর Windows PowerShell, আর চালাবেন **agent** হিসেবে। পিসির সামনে থাকলে Start মেনুতে PowerShell খুঁজে **Run as administrator** দিন।

---

## ধাপ ২: পিসি পরীক্ষা করুন

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\1-PC-Check.ps1"
```

এটি কিছু বদলায় না, মোছেও না। রিপোর্ট থাকে `C:\ProgramData\OfficeScan` ফোল্ডারে।

| রিপোর্টে যা দেখবেন | মানে | করণীয় |
|---|---|---|
| `0 item(s) to check` | চেনা লক্ষণ পাওয়া যায়নি | তবু ধাপ ৩ করুন |
| `[CHECK]` | একজন মানুষের দেখা দরকার, নিশ্চিত ভাইরাস নয় | নাম ও ঠিকানা মিলিয়ে দেখুন |
| `Real-time protection is OFF` | Defender বন্ধ | অন্য অ্যান্টিভাইরাস না থাকলে চালু করুন |
| `Defender exclusion` | Defender ওই জায়গা স্ক্যান করে না | আপনি না দিয়ে থাকলে সন্দেহজনক |
| `INCOMPLETE` | Administrator হিসেবে চলেনি | আবার চালান |

---

## ধাপ ৩: ভাইরাস স্ক্যান করে সরান

**৩.১ শুধু স্ক্যান।** প্রথমবার প্রায় ২১৫ MB ClamAV ও আলাদা করে ভাইরাসের তালিকা ডাউনলোড হবে।

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\4-ClamAV-Scan.ps1"
```

**৩.২ তালিকা দেখুন।** নিজেদের সফটওয়্যার ভুল করে ধরা পড়েছে কি না, মিলিয়ে নিন।

**৩.৩ ভাইরাস সরান।** ফাইল মোছা হয় না, `C:\Program Files\OfficeScanClamAV\quarantine` ফোল্ডারে সরানো হয়।

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\4-ClamAV-Scan.ps1" -Quarantine
```

**৩.৪ Defender দিয়েও স্ক্যান করুন।**

```powershell
Update-MpSignature
Start-MpScan -ScanType FullScan
```

**৩.৫ সন্দেহজনক পিসিতে offline scan দিন।** এতে **পিসি সঙ্গে সঙ্গে রিস্টার্ট হয়**, তাই আগে সব কাজ সেভ করান।

```powershell
Start-MpWDOScan
```

**৩.৬ ধাপ ২ আবার চালান।** একই সন্দেহজনক জিনিস ফিরে এলে দরকারি ফাইলের ব্যাকআপ নিয়ে Windows নতুন করে ইনস্টল করুন।

| ফলাফল | মানে |
|---|---|
| `RESULT: 0 infected file(s)` | ClamAV কিছু পায়নি |
| `RESULT: 1` বা তার বেশি | ভাইরাস পাওয়া গেছে, ৩.২ থেকে করুন |
| `SCAN FAILED` | **পিসি পরীক্ষা হয়নি।** এটিকে পরিষ্কার ধরবেন না |
| `STOP: there are no virus signatures` | তালিকা নামেনি, ইন্টারনেট বা firewall দেখুন |

ভাইরাস পাওয়া পিসির ব্যবহারকারীর মেইল ও ব্যাংকের পাসওয়ার্ড **অন্য একটি পরিষ্কার পিসি থেকে** বদলান।

---

## ধাপ ৪: পেনড্রাইভের ফাইল ফেরত আনুন

ফাইলগুলো সাধারণত মুছে যায় না, লুকানো থাকে। কাজটি পরিষ্কার পিসিতে করুন। `E:` বদলে নিজের পেনড্রাইভের অক্ষর দিন।

**৪.১ শুধু দেখুন, কিছু বদলাবে না।**

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\2-USB-Repair.ps1" -Drive E:
```

**৪.২ তালিকা ঠিক থাকলে মেরামত করুন।**

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\2-USB-Repair.ps1" -Drive E: -Apply
```

**৪.৩ পেনড্রাইভটি স্ক্যান করুন।**

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\4-ClamAV-Scan.ps1" -Path E: -Quarantine
```

- `Suspicious, to quarantine`: এগুলো `C:\ProgramData\OfficeScan\Quarantine` ফোল্ডারে সরানো হয়। আগের ঠিকানা `list.csv` ফাইলে থাকে।
- `Look at these yourself`: স্ক্রিপ্ট এগুলো ছোঁয় না। **খুলবেন না।** চিনতে না পারলে মুছে দিন।
- দরকারি ফাইল পিসিতে কপি করে পেনড্রাইভটি format করলে সবচেয়ে নিরাপদ।

---

## ধাপ ৫: ফোনে সতর্কতা চালু করুন

সব সময় চালু থাকে এমন একটি Linux সার্ভার বা VM লাগবে, যাতে Docker আছে। না থাকলে এই ধাপ পরে করুন, বাকিগুলো এটি ছাড়াই চলবে।

**৫.১** সার্ভারে একটি ফোল্ডারে `docker-compose.yml` নামে এটি সেভ করুন। `SERVER-IP` বদলে সার্ভারের IP দিন।

```yaml
services:
  ntfy:
    image: binwiederhier/ntfy
    restart: unless-stopped
    command: serve
    environment:
      NTFY_BASE_URL: http://SERVER-IP:8080
      NTFY_CACHE_FILE: /var/lib/ntfy/cache.db
      NTFY_AUTH_FILE: /var/lib/ntfy/auth.db
      NTFY_AUTH_DEFAULT_ACCESS: deny-all
      NTFY_UPSTREAM_BASE_URL: https://ntfy.sh
    volumes:
      - ./ntfy-data:/var/lib/ntfy
    ports:
      - 8080:80
```

`NTFY_UPSTREAM_BASE_URL` লাইনটি iPhone-এ দ্রুত খবর পেতে লাগে। সবার Android হলে মুছে দিন।

**৫.২** একই ফোল্ডারে একটি একটি করে চালান। দুইবার নতুন পাসওয়ার্ড চাইবে।

```bash
docker compose up -d
docker compose exec ntfy ntfy user add --role=admin admin1
docker compose exec ntfy ntfy user add pcs
docker compose exec ntfy ntfy access pcs office-alerts wo
docker compose exec ntfy ntfy token add pcs
```

শেষ কমান্ড `tk_` দিয়ে শুরু একটি token দেবে, লিখে রাখুন। `pcs` account শুধু খবর পাঠাতে পারে, পড়তে পারে না।

**৫.৩** ফোনে **ntfy** অ্যাপ নিন। সার্ভার হিসেবে `http://SERVER-IP:8080` দিন, `admin1` দিয়ে লগইন করে `office-alerts` subscribe করুন।

**৫.৪** প্রতিটি পিসিতে চালান। `SERVER-IP` ও `tk_XXXX` বদলান।

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\3-Setup-Alerts.ps1" -NtfyUrl http://SERVER-IP:8080/office-alerts -Token tk_XXXX
```

`Done` লেখা এলে আর ফোনে `Test` বার্তা এলে কাজ হয়েছে।

**৫.৫** সাপ্তাহিক স্ক্যান চালু করুন। এটি এখনই একবার স্ক্যান করবে, পরে প্রতি বুধবার দুপুর ১টা থেকে ৩টার মধ্যে।

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\4-ClamAV-Scan.ps1" -Weekly
```

> পোর্ট 8080 ইন্টারনেটে খুলবেন না। অফিসের বাইরে খবর পেতে ফোনে VPN ব্যবহার করুন, অথবা সার্ভারে HTTPS বসান।

---

## ধাপ ৬: ভাইরাস আবার ঢোকা ঠেকান

```powershell
# AutoRun বন্ধ
reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun /t REG_DWORD /d 255 /f

# VBS ও JS স্ক্রিপ্ট বন্ধ
reg add "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" /v Enabled /t REG_DWORD /d 0 /f
```

অফিসের কোনো সফটওয়্যার VBS ব্যবহার করলে দ্বিতীয়টি সেটি বন্ধ করে দেবে। সমস্যা হলে ফিরিয়ে আনুন:

```powershell
reg delete "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" /v Enabled /f
```

এর সঙ্গে:

- সবাই দৈনন্দিন কাজে standard account ব্যবহার করবেন, admin নয়।
- Windows Update চালু রাখুন।
- জরুরি ফাইলের একটি কপি এমন ডিস্কে রাখুন, যা কাজ শেষে খুলে রাখা হয়।
- পেনড্রাইভের বদলে শেয়ার ফোল্ডার ব্যবহার করুন।
- crack বা activator নিষেধ করুন।

---

## Outlook বা মেইলে সন্দেহ হলে

MeshCentral, ClamAV বা ntfy মেইলে ঢোকা হ্যাকার ধরতে পারে না। পরিষ্কার পিসি থেকে করুন:

1. মেইলের পাসওয়ার্ড বদলান।
2. সব ডিভাইস থেকে sign out করুন।
3. অচেনা forwarding ও inbox rule মুছুন। cPanel হলে **Forwarders** ও **Email Filters** দেখুন।
4. লগইনের ইতিহাসে অচেনা দেশ বা ডিভাইস খুঁজুন।
5. MFA চালু করুন।

---

## নিয়মিত কাজ

| কখন | কাজ |
|---|---|
| ফোনে খবর এলে | পিসি আলাদা করে ধাপ ২ ও ৩ |
| প্রতি সপ্তাহে | MeshCentral-এ দেখুন কোন পিসি অনেক দিন অফলাইন |
| প্রতি মাসে | সব পিসিতে ধাপ ২, আর MeshCentral-এর আপডেট |

## সব সরিয়ে ফেলতে চাইলে

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\OfficeScan\3-Setup-Alerts.ps1" -Uninstall
Unregister-ScheduledTask -TaskName "OfficeScan ClamAV weekly" -Confirm:$false
```

তারপর `C:\Program Files\OfficeScanClamAV` ও `C:\Program Files\OfficeScan` ফোল্ডার মুছুন। প্রথমটি মুছলে সেখানে সরানো ফাইলও মুছে যাবে।

## সমস্যা হলে

| সমস্যা | সমাধান |
|---|---|
| `running scripts is disabled` | কমান্ডে `-ExecutionPolicy Bypass` আছে কি না দেখুন |
| `Could not protect the folder` | Administrator বা agent হিসেবে চালান |
| `the test message was not sent` | উপরের `Error:` লাইন, IP, পোর্ট ও token দেখুন |
| `needs 64-bit Windows` | MeshCentral-এর 64-bit agent বসান, অথবা পিসির সামনে বসে চালান |
| `download does not match` | আবার চেষ্টা করুন। বারবার হলে ফাইলটি ব্যবহার করবেন না |
| MeshCentral-এ ফলাফল আসে না | স্ক্যান লম্বা হলে হতে পারে। `C:\ProgramData\OfficeScan`-এ log দেখুন |

## ফাইল আসল কি না মেলান

```powershell
Get-FileHash "C:\Program Files\OfficeScan\*.ps1" | Format-List
```

| ফাইল | SHA256 |
|---|---|
| `1-PC-Check.ps1` | `9A27F31056353970A7DB03DD536BFEF8150139F9EBFADC273DA3F10652C354C7` |
| `2-USB-Repair.ps1` | `68ADCCCCF335472E6980F559A5324E1BF49CB74D5DCFFE31A4A71E4E1148CD20` |
| `3-Setup-Alerts.ps1` | `2EAE30320F3002E60A78009231AC607749F81D1EF812A61C362922F814DAF21F` |
| `4-ClamAV-Scan.ps1` | `D85FA660D37F2409E415C75EFE8CCE823C679016E41F2107C02E8389500DBF1C` |
