# Decisions

Small choices made while building, and why.

| Date | Decision | Why |
|---|---|---|
| 2026-12-31 | Name is OfficeAdminStarter | Chosen by the owner. The first name, OfficeScan, is also a Trend Micro product |
| 2026-12-31 | No real addresses in the repository | It is public. The IP and networks are given at install time |
| 2026-12-31 | Severity is worked out each time a page opens, from the stored facts | New rules apply to old reports at once, and nothing can go out of step |
| 2026-12-31 | Certificate is valid for 10 years | Every PC pins it. A new one means visiting every PC |
| 2026-12-31 | One enrolment zip works for 7 days for many PCs | One download for 45 PCs. It can be cancelled |
| 2026-12-31 | The zip is uploaded to `C:\Program Files` | Normal users cannot change files there, unlike files put in `C:\` |
| 2026-12-31 | LAN check is inside the server (`allowed_networks`) | One place to change when a VPN is added. A second firewall layer comes in stage 5 |
| 2026-12-31 | "Under 5 GB" is ignored for drives smaller than 32 GB | Small recovery partitions would always be red |
| 2026-12-31 | Drives that are not on a real disk are skipped | Google Drive shows itself as a fixed drive |
| 2026-12-31 | Process exclusions such as `powershell.exe` are critical | They let any script pass, like excluding `ps1` |
| 2026-12-31 | Plain ASCII only inside generated commands | PowerShell treats curly quotes as quotes, and CMD damages Bangla letters |
| 2026-12-31 | No sqlx macros | They crashed the compiler on Windows. The few lines they save are written by hand |
| 2026-12-31 | Retry queue (stage 4) and TOTP (stage 5) are not in yet | Build order in CLAUDE.md. Until then an unsent report is lost, and the scan says "NOT SENT" |
| 2026-12-31 | `client/Repair-UsbDrive.ps1` replaces `reference/2-USB-Repair.ps1` | The older script never ends when a folder's name is one invisible character (U+00A0), which shortcut viruses often use. Confirmed with a fake drive |
| 2026-12-31 | USB repair refuses to run without a compared copy | The owner's data matters more than speed. `-NoBackup` skips it on purpose |
| 2026-12-31 | Known signs of the shortcut worm and an active or executed threat cannot be marked as known | A click by mistake would hide a real infection |
| 2026-12-31 | An approval is tied to the command and the signer, or the SHA-256 when there is no valid signature | A signed program can update without asking again. Any other change asks again |
| 2026-12-31 | Local administrators are approved by name, all others by SID | A local account has a different SID on every PC |
| 2026-12-31 | One MeshCentral agent is fine, a second one is a warning | The owner uses MeshCentral. A second agent would belong to someone else |
| 2026-12-31 | A startup entry whose file is gone from `C:` is not shown | It cannot start, and many uninstallers leave one behind |
| 2026-12-31 | `sec.clamav` comes in stage 4 with the deep scan | It needs the deep scan to have a result |
| 2026-12-31 | GitHub builds the release when a version tag is pushed | The owner alone commits, tags and pushes. No build tools are needed on his PC |
| 2026-12-31 | The web pages are in Bangla and English, Bangla first | Asked by the owner. The choice is a cookie, so each browser has its own |
| 2026-12-31 | Known items are stored in both languages | The list page would otherwise mix languages |
| 2026-12-31 | README stays short, details are in `docs/` | Asked by the owner |
