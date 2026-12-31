# Development

[← README](../README.md)

- Server: `cargo test` in `server/`.
- Client: run Pester 5 on `client/tests` in Windows PowerShell 5.1.
- Build a release by hand: install [Rust](https://rustup.rs) and Python, then `pip install ziglang cargo-zigbuild` and `bash deploy/build-release.sh` (Git Bash on Windows). The file appears in `dist/`.
- Page text is written twice, side by side: `t("বাংলা", "English")` in Rust and templates, and `guides.bn.toml` with `guides.en.toml` in `server/content/`. A test fails if the commands of the two guides differ.
- Design notes: [CLAUDE.md](../CLAUDE.md) and [decisions.md](decisions.md).

## নতুন version প্রকাশ করা

`server/Cargo.toml` ও `client/Invoke-OfficeAdminStarter.ps1`-এ একই version লিখুন। **আগে commit**, তারপর tag, তারপর push:

```
git tag v0.3.0
git push origin main v0.3.0
```

GitHub নিজে পরীক্ষা চালিয়ে **Releases** পাতায় `officeadminstarter.tar.gz` ও তার SHA-256 রাখবে। কোনো পরীক্ষা ব্যর্থ হলে release হবে না। আপনার branch-এর নাম `main` না হলে সেটি বদলে নিন।
