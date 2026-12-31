# Handoff

[← README](../README.md)

State on 2026-12-31. Delete or rewrite this file when the list below is done.

## Where things are

| Part | State |
|---|---|
| Stage 1 | Done. Server installed on a Debian machine, one PC enrolled and scanned through MeshCentral |
| Stage 2, `v0.2.0` | Released. The owner still has to agree with the severity of every item on 5 real PCs |
| `0.3.0`: Bangla and English pages, short README, `docs/` | Written, **not fully tested, not released** |
| Stage 3 | Not started |

## Tests of 0.3.0

Last full run of `cargo test`: 46 of 49 passed. The PC was very slow because of a Defender full scan.

- `approval_keeps_the_history` and `pages_need_a_login`: `PoolTimedOut` while opening the test database. Probably the slow PC, not proven.
- `english_pages`: the test did not expect a Bangla file name in the sample report. The test is changed, but has not run since.

After that run these also changed: the text of the full scan command in both guides, and the version number.

Not run for 0.3.0: Pester tests, screenshots of the English pages, the release build, the update of a server that already has data (migration `0003`).

## Next steps

1. `cargo test` in `server/`, then Pester on `client/tests`. See [development.md](development.md).
2. Look at the English and Bangla pages at desktop and phone width, above all the top bar with the language buttons.
3. When all is fine: commit, tag `v0.3.0`, push. Do not tag before that. The tag starts the release build.
4. Back up the server, then update it. See [maintenance.md](maintenance.md).
5. Collect the red and yellow items of the first real PC and correct wrong severities. Then 5 PCs.
6. Stage 3: Windows, software and common problems.

## Not tested anywhere yet

- `proxmox.sh` on a real Proxmox host.
- `Uninstall-OfficeAdminStarter.ps1`.

## Learned

- A Defender full scan can make a PC almost unusable for hours, and the MeshCentral agent can stop answering. The guide now says to run it after office hours.
