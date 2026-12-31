# OfficeAdminStarter

অফিসের Windows পিসিগুলোর স্বাস্থ্য ও নিরাপত্তা এক জায়গায়, সহজ বাংলায়।

*A small self-hosted server that shows the health and security of office Windows PCs in simple Bangla. Rust server, PowerShell collector, made for one admin with Proxmox and MeshCentral. [English summary](#english-summary)*

1. MeshCentral-এ একটি পিসি খুলে একটি কমান্ড পেস্ট করবেন।
2. পিসি নিজেকে পরীক্ষা করে আপনার সার্ভারে রিপোর্ট পাঠাবে।
3. ব্রাউজারে দেখবেন কী সমস্যা, কতটা জরুরি, আর কী করতে হবে।

**সার্ভার কখনো কোনো পিসিতে কিছু চালায় না।** সে শুধু রিপোর্ট নেয় আর পরামর্শ দেখায়।

## এখন কী কী আছে

এটি প্রথম ধাপ। চারটি পরীক্ষা আছে:

| পরীক্ষা | কী দেখে |
|---|---|
| Defender-এর সার্বক্ষণিক সুরক্ষা | চালু আছে কি না, অন্য অ্যান্টিভাইরাস আছে কি না |
| Defender কী ধরেছে | সক্রিয়, চালু হওয়া বা আটকানো হুমকি |
| Defender যেখানে পরীক্ষা করে না | বাদ দেওয়া ফোল্ডার, প্রোগ্রাম ও ফাইলের ধরন |
| ডিস্কে খালি জায়গা | প্রতিটি ড্রাইভ |

পেনড্রাইভ পরিষ্কার করা, Windows Update, সাপ্তাহিক স্ক্যান ও অন্য পরীক্ষা এখনো নেই।

## যা যা লাগবে

- Proxmox VE সার্ভার, আর সেখানে ইন্টারনেট (ইনস্টলের সময় Debian নামাতে)
- অফিসের নেটওয়ার্কে একটি **খালি IP ঠিকানা**
- Windows 10 বা 11 পিসি
- MeshCentral 1.3.3 বা নতুন, 2FA চালু

MeshCentral যার হাতে, সব পিসি তার হাতে। তাই সেটি আগে নিরাপদ করুন।

## ধাপ ১: আপনার IP ঠিক করুন

নিচের উদাহরণে এই ঠিকানাগুলো আছে। **নিজেরগুলো বসাবেন।**

| কী | উদাহরণ | কোথায় পাবেন |
|---|---|---|
| সার্ভারের IP | `192.168.0.50/24` | এমন ঠিকানা, যা কেউ ব্যবহার করে না। রাউটারের DHCP range-এর বাইরে হলে ভালো |
| রাউটারের IP | `192.168.0.1` | যেকোনো পিসিতে `ipconfig` চালিয়ে **Default Gateway** দেখুন |
| অফিসের নেটওয়ার্ক | `192.168.0.0/24` | সার্ভারের IP-র শেষ সংখ্যাটি 0 করলে সাধারণত এটিই হয় |

> IP ভেবে ঠিক করুন। এটি সার্ভারের certificate ও প্রতিটি পিসির সেটিংয়ে বসে যায়। পরে বদলালে সব পিসিতে আবার ইনস্টল করতে হবে।

## ধাপ ২: ইনস্টলের ফাইল নিন

GitHub-এর **Releases** পাতায় `officeadminstarter.tar.gz` থাকলে সেটি নামান। না থাকলে নিজে বানান:

```bash
pip install ziglang cargo-zigbuild
bash deploy/build-release.sh
```

আগে [Rust](https://rustup.rs) ও Python থাকতে হবে। Windows-এ Git Bash থেকে চালান। ফাইলটি `dist` ফোল্ডারে পাবেন।

## ধাপ ৩: Proxmox-এ ইনস্টল করুন

ফাইলটি Proxmox-এ পাঠান। `PROXMOX-IP` বদলে নিন।

```bash
scp dist/officeadminstarter.tar.gz root@PROXMOX-IP:/root/
```

এবার Proxmox-এর **Shell** খুলে চালান। তিনটি ঠিকানাই নিজের বসান।

```bash
cd /root && tar xzf officeadminstarter.tar.gz && cd officeadminstarter
bash proxmox.sh install 192.168.0.50/24 192.168.0.1 192.168.0.0/24
```

এটি নিজে থেকে একটি ছোট Debian container বানাবে (2 core, 1 GB RAM, 10 GB disk) আর সার্ভার চালু করবে। শেষে এমন লেখা আসবে:

```
OK: the server is running.
SETUP CODE: XXXX-XXXX-XXXX-XXXX
Address: https://192.168.0.50:8443
```

**SETUP CODE লিখে রাখুন।** `STOP:` দেখালে তার পাশের লেখাটি পড়ুন, কারণ সেখানেই থাকে।

VPN থেকেও খুলতে চাইলে শেষে কমা দিয়ে VPN-এর নেটওয়ার্ক যোগ করুন: `192.168.0.0/24,10.8.0.0/24`

অন্য storage বা bridge লাগলে:

```bash
STORAGE=local-zfs BRIDGE=vmbr1 bash proxmox.sh install 192.168.0.50/24 192.168.0.1 192.168.0.0/24
```

## ধাপ ৪: প্রথমবার ঢুকুন

1. অফিসের পিসি থেকে `https://192.168.0.50:8443` খুলুন (নিজের IP)।
2. ব্রাউজার সতর্ক করবে। এটি স্বাভাবিক, কারণ certificate-টি সার্ভার নিজে বানিয়েছে। **Advanced**, তারপর **Continue** দিন।
3. SETUP CODE লিখুন আর নিজের পাসওয়ার্ড ঠিক করুন।

## ধাপ ৫: পিসি যোগ করুন

প্রথমে **একটি** পিসিতে করুন। ঠিক থাকলে ৫টিতে, তারপর বাকিগুলোতে।

1. ওয়েব পাতায় **নতুন পিসি যোগ** খুলে `OfficeAdminStarter-client.zip` নামান।
2. MeshCentral-এ পিসিটি খুলে **Files** ট্যাবে `C:\Program Files` ফোল্ডারে zip-টি upload করুন।
3. **Terminal** ট্যাবে ওয়েব পাতার ইনস্টল কমান্ডটি পেস্ট করুন।
4. `OK: report sent.` এলে ওয়েব পাতায় পিসিটি দেখা যাবে।

পরে আবার স্ক্যান করতে:

```
powershell -NoProfile -ExecutionPolicy Bypass -File "C:\Program Files\OfficeAdminStarter\Invoke-OfficeAdminStarter.ps1"
```

> zip ফাইলটি কাউকে দেবেন না, GitHub-এও রাখবেন না। ভেতরে আপনার সার্ভারে পিসি যোগ করার কোড থাকে। সেটি ৭ দিন চলে, আর ওয়েব পাতা থেকে বাতিল করা যায়।

## দরকারি কাজ

সবগুলো Proxmox Shell-এ, `/root/officeadminstarter` ফোল্ডার থেকে।

| কাজ | কমান্ড |
|---|---|
| নতুন version বসানো | নতুন ফাইলটি খুলে `bash proxmox.sh update` |
| পাসওয়ার্ড ভুলে গেলে | `bash proxmox.sh setup-code` |
| container-এর নম্বর (CTID) দেখা | `pct list` |
| সার্ভারের log দেখা | `pct exec CTID -- journalctl -u officeadminstarter -n 50` |
| সেটিংস বদলানো | `pct exec CTID -- nano /etc/officeadminstarter/config.toml` |
| সেটিংস বদলের পর | `pct exec CTID -- systemctl restart officeadminstarter` |

Proxmox-এর **Datacenter > Backup** থেকে container-টির নিয়মিত backup চালু করুন। certificate ও সব পিসির তথ্য এর ভেতরেই থাকে।

## সমস্যা হলে

| যা দেখছেন | কী করবেন |
|---|---|
| ওয়েব পাতা খালি বা 403 | আপনার পিসির নেটওয়ার্ক `allowed_networks`-এ আছে কি না, দেখুন |
| `The server did not answer` | পিসি থেকে সার্ভারের IP ping হয় কি না, দেখুন |
| `The certificate is not the one from our server` | সার্ভার নতুন করে ইনস্টল হয়ে থাকলে নতুন zip দিয়ে পিসিতে আবার ইনস্টল করুন। না হলে থামুন, মাঝে কেউ থাকতে পারে |
| `The enrolment code is expired or cancelled` | নতুন zip নামিয়ে আবার করুন |
| `WAITING` | এক নামের পিসি আগেই আছে। ওয়েব পাতায় অনুমতি দিন |

## নিরাপত্তা ও গোপনীয়তা

- শুধু HTTPS। প্রতিটি পিসি সার্ভারের certificate মিলিয়ে নেয়।
- প্রতিটি পিসির আলাদা key আছে, আর তা দিয়ে শুধু নিজের রিপোর্ট পাঠানো যায়।
- পোর্ট 8443 ইন্টারনেটে খুলবেন না। বাইরে থেকে VPN দিয়ে ঢুকুন।
- ফাইলের ভেতরের লেখা, ব্রাউজারের history, পাসওয়ার্ড বা স্ক্রিনের ছবি নেওয়া হয় না। Defender যে ফাইল ধরেছে, শুধু তার নাম ও ঠিকানা আসে।
- অফিসের সবাইকে জানিয়ে দিন যে পিসিগুলো পরীক্ষা করা হয়।

## English summary

OfficeAdminStarter collects facts from Windows 10/11 PCs with a read-only PowerShell script and shows, in Bangla, what is wrong and which command fixes it. The server never runs anything on a PC. This is an early version with four checks.

- **Install:** build with `deploy/build-release.sh`, copy `dist/officeadminstarter.tar.gz` to a Proxmox host, then run `bash proxmox.sh install SERVER_IP/BITS GATEWAY ALLOWED_NETWORKS`. On plain Debian, run `bash install.sh SERVER_IP ALLOWED_NETWORKS` instead.
- **Develop:** `cargo test` in `server/`. For the client, run Pester 5 on `client/tests` in Windows PowerShell 5.1.
- **Design notes:** `CLAUDE.md` and `docs/decisions.md`.

## License

[MIT](LICENSE). The embedded font is Noto Sans Bengali, under the SIL Open Font License (`server/static/FONT-LICENSE.txt`).
