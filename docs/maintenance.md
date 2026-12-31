# সার্ভারের যত্ন

[← README](../README.md)

নিচের কমান্ডগুলো সার্ভারের ভেতরে **root** হয়ে চালান। Proxmox-এর container হলে আগে host-এ `pct list` দিয়ে নম্বর (CTID) দেখে `pct enter CTID` দিন।

## পাসওয়ার্ড ভুলে গেলে

পিসির তালিকা ও রিপোর্ট থেকে যাবে। শেষ কমান্ডটি নতুন SETUP CODE দেখাবে।

```bash
systemctl stop officeadminstarter
runuser -u officeadminstarter -- /opt/officeadminstarter/officeadminstarter-server /etc/officeadminstarter/config.toml reset-password
systemctl start officeadminstarter
sleep 3
journalctl -u officeadminstarter -o cat -n 20 | grep "SETUP CODE" | tail -n 1
```

`proxmox.sh` দিয়ে ইনস্টল করলে host থেকে `bash proxmox.sh setup-code` দিলেও হবে।

## নতুন version বসানো

[ইনস্টলের ধাপ ২](install.md#ধাপ-২-ফাইল-নামান)-এর মতো নতুন ফাইল নামিয়ে খুলুন। পুরোনো ফাইল দুটি আগে মুছুন: `rm -f /root/officeadminstarter.tar.gz*`। তারপর:

- Debian মেশিনে: `bash install.sh`
- Proxmox host-এ: `bash proxmox.sh update`

সেটিংস ও তথ্য থেকে যায়।

পিসির script নতুন করতে ওয়েব পাতা থেকে নতুন zip নামিয়ে পিসিতে আবার ইনস্টল কমান্ডটি চালান।

## দরকারি কমান্ড

| কাজ | কমান্ড |
|---|---|
| চলছে কি না | `systemctl status officeadminstarter` |
| log দেখা | `journalctl -u officeadminstarter -n 50` |
| সেটিংস বদলানো | `nano /etc/officeadminstarter/config.toml` |
| সেটিংস বদলের পর | `systemctl restart officeadminstarter` |

## Backup

Proxmox-এর **Datacenter > Backup** থেকে মেশিনটির নিয়মিত backup চালু করুন। certificate ও সব পিসির তথ্য এর ভেতরেই থাকে।

## সমস্যা হলে

| যা দেখছেন | কী করবেন |
|---|---|
| ওয়েব পাতা খালি বা 403 | আপনার পিসির নেটওয়ার্ক `allowed_networks`-এ আছে কি না, দেখুন |
| `The server did not answer` | পিসি থেকে সার্ভারের IP ping হয় কি না, দেখুন |
| `The certificate is not the one from our server` | সার্ভার নতুন করে ইনস্টল হয়ে থাকলে নতুন zip দিয়ে পিসিতে আবার ইনস্টল করুন। না হলে থামুন, মাঝে কেউ থাকতে পারে |
| `The enrolment code is expired or cancelled` | নতুন zip নামিয়ে আবার করুন |
| `WAITING` | এক নামের পিসি আগেই আছে। ওয়েব পাতায় অনুমতি দিন |
