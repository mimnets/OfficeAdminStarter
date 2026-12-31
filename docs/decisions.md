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

## Known problems

- `reference/2-USB-Repair.ps1` never ends when the drive has a folder whose name is one invisible character
  (U+00A0). Shortcut viruses often use exactly that. Tested on 2026-12-31 with a fake drive. It must be replaced
  before the USB guide is written. `reference/` itself is not edited.
