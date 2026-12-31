# সার্ভার ইনস্টল

[← README](../README.md)

## যা যা লাগবে

- Proxmox VE সার্ভার, অথবা আগে থেকে চালু একটি 64-bit Debian মেশিন
- ইনস্টলের সময় সেখানে ইন্টারনেট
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

## ধাপ ২: ফাইল নামান

সার্ভারে **root** হয়ে চালান। root না হলে আগে `sudo -i` বা `su -` দিন।

```bash
cd /root
wget https://github.com/mimnets/OfficeAdminStarter/releases/latest/download/officeadminstarter.tar.gz
wget https://github.com/mimnets/OfficeAdminStarter/releases/latest/download/officeadminstarter.tar.gz.sha256
sha256sum -c officeadminstarter.tar.gz.sha256
```

`OK` দেখালে এগিয়ে যান। `FAILED` দেখালে থামুন।

```bash
tar xzf officeadminstarter.tar.gz && cd officeadminstarter
```

`git clone` করার দরকার নেই। সেখানে চালানোর প্রোগ্রাম থাকে না।

## ধাপ ৩: ইনস্টল করুন

`command -v pct` চালান। কিছু দেখালে সেটি Proxmox host, তখন **ক**। কিছু না দেখালে **খ**।

**ক. Proxmox host।** এটি নিজে একটি ছোট Debian container বানায় (2 core, 1 GB RAM, 10 GB disk)। তিনটি ঠিকানাই নিজের দিন।

```bash
bash proxmox.sh install 192.168.0.50/24 192.168.0.1 192.168.0.0/24
```

অন্য storage বা bridge লাগলে সামনে `STORAGE=local-zfs BRIDGE=vmbr1` লিখুন।

**খ. Debian মেশিন বা container।** মেশিনটির নিজের IP দিন। IP-টি fixed হতে হবে।

```bash
bash install.sh 192.168.0.50 192.168.0.0/24
```

VPN থেকেও খুলতে চাইলে শেষে কমা দিয়ে যোগ করুন: `192.168.0.0/24,10.8.0.0/24`

শেষে এমন লেখা আসবে:

```
OK: the server is running.
SETUP CODE: XXXX-XXXX-XXXX-XXXX
Address: https://192.168.0.50:8443
```

`STOP:` দেখালে পাশের লেখাটি পড়ুন, কারণ সেখানেই থাকে।

## ধাপ ৪: প্রথমবার ঢুকুন

1. অফিসের পিসি থেকে `https://192.168.0.50:8443` খুলুন (নিজের IP)।
2. ব্রাউজার সতর্ক করবে। এটি স্বাভাবিক, কারণ certificate-টি সার্ভার নিজে বানিয়েছে। **Advanced**, তারপর **Continue** দিন।
3. SETUP CODE লিখুন আর নিজের পাসওয়ার্ড ঠিক করুন।

SETUP CODE একবারই লাগে। এরপর শুধু পাসওয়ার্ড দিয়ে ঢুকবেন। ভুলে গেলে [পাসওয়ার্ড বদলানো](maintenance.md#পাসওয়ার্ড-ভুলে-গেলে) দেখুন।

পরের কাজ: [পিসি যোগ করা](usage.md)।
