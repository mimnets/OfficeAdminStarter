# OfficeAdminStarter

অফিসের Windows পিসিগুলোর স্বাস্থ্য ও নিরাপত্তা এক জায়গায়, সহজ বাংলায়।

*A small self-hosted server that shows the health and security of office Windows PCs in simple Bangla. Rust server, PowerShell collector, made for one admin with Proxmox and MeshCentral. [English summary](#english-summary)*

1. MeshCentral-এ একটি পিসি খুলে একটি কমান্ড পেস্ট করবেন।
2. পিসি নিজেকে পরীক্ষা করে আপনার সার্ভারে রিপোর্ট পাঠাবে।
3. ব্রাউজারে দেখবেন কী সমস্যা, কতটা জরুরি, আর কী করতে হবে।

**সার্ভার কখনো কোনো পিসিতে কিছু চালায় না।** সে শুধু রিপোর্ট নেয় আর পরামর্শ দেখায়।

## শুরু করুন

1. [সার্ভার ইনস্টল করুন](docs/install.md)
2. [পিসি যোগ করুন ও স্ক্যান চালান](docs/usage.md)

## সব নির্দেশনা

| কী দরকার | কোথায় |
|---|---|
| ইনস্টল, IP ঠিক করা, প্রথম login | [docs/install.md](docs/install.md) |
| পিসি যোগ, কী কী পরীক্ষা হয়, পেনড্রাইভ মেরামত | [docs/usage.md](docs/usage.md) |
| পাসওয়ার্ড ভুলে গেলে, update, backup, সমস্যা হলে | [docs/maintenance.md](docs/maintenance.md) |
| নিজে build করা, নতুন version প্রকাশ | [docs/development.md](docs/development.md) |

## নিরাপত্তা ও গোপনীয়তা

- শুধু HTTPS। প্রতিটি পিসি সার্ভারের certificate মিলিয়ে নেয়।
- প্রতিটি পিসির আলাদা key আছে, আর তা দিয়ে শুধু নিজের রিপোর্ট পাঠানো যায়।
- পোর্ট 8443 ইন্টারনেটে খুলবেন না। বাইরে থেকে VPN দিয়ে ঢুকুন।
- ফাইলের ভেতরের লেখা, ব্রাউজারের history, পাসওয়ার্ড বা স্ক্রিনের ছবি নেওয়া হয় না। ফাইলের নাম ও ঠিকানা আসে শুধু Defender যা ধরেছে, যা নিজে নিজে চালু হয়, আর লুকানোর জায়গার স্ক্রিপ্ট ও প্রোগ্রামের। Administrator-দের account-এর নামও আসে।
- অফিসের সবাইকে জানিয়ে দিন যে পিসিগুলো পরীক্ষা করা হয়।

## English summary

OfficeAdminStarter collects facts from Windows 10/11 PCs with a read-only PowerShell script. Fixed rules on your own server decide what is wrong and show, in Bangla, which command fixes it. No AI, no cloud, and the server never runs anything on a PC. Early version. See [install](docs/install.md) and [development](docs/development.md).

## License

[MIT](LICENSE). The embedded font is Noto Sans Bengali, under the SIL Open Font License (`server/static/FONT-LICENSE.txt`).
