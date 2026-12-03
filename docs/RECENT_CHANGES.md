# Recent changes

Commit-level summary of the current development line, newest first.
Dependency bumps and generated knowledge-base rebuilds are omitted.

| Commit | Change |
|--------|--------|
| `433560a` | Anti-analysis knobs configurable from `payload.json` (`anti_analysis`): build-time `AA_SKIP_*`/`AA_JITTER_SLEEP`/`AA_BIOS_TOKENS_C` exports plus per-run env overrides, so one run can isolate which check misfires. |
| `87fc55e` | Stub stage fetch ported from WinInet to WinHttp (WinInet is unsupported in session 0 — WinRM/WMI delivery silently failed) and `LZ_ALLOW_VM=1` escape hatch added to the BIOS vendor check. |
| `f335f2f` | Basic-auth header on the lazy configuration fetch; probofs-style `extern __imp_*` handling for BOF objects; desktop BOF argument fixes. |
| `437a30d` | Ported the BOF plumbing and URL host:port parsing into the `gen_beacon.sh` template. |
| `ae508e5` | Parse host and port in `DownloadToBuffer` instead of hardcoding port 443. Reverted by `28a5a84`; the template port source is `437a30d`. |
| `9760c49` | Removed QEMU from the BIOS sandbox blacklist for the QEMU-based WinBox lab; VMware, VBox and Xen remain detected. |
| `c62c262` | Added the desktop capture and view-only RFB VNC server BOF. |
| `6aa4957` | Scrubbed the default C2 password from tracked files. |
| `e6bf199` | Ignored build artifacts containing baked credentials. |
| `c7f3ed1` | Renamed the output to `beacon.exe` and staged it through the C2 `/s/` endpoint using `STAGE_PORT`. |
| `e3f8846` | Deployment test pass. |
| `1c0c73c` | Documentation pass. |
| `0cda7db` | v1 beacon line established. |

## What changed operationally

- The generated beacon fetches its runtime configuration with Basic
  authentication over WinHTTP; credentials come from generation-time
  values and must never be committed.
- BOF downloads accept host and port from the URL, and the loader keeps
  `__imp_*` thunks so probofs-style COFF objects resolve their imports.
- The desktop BOF is documented in [DESKTOP_VNC.md](DESKTOP_VNC.md);
  staging and build details are in [STAGING.md](STAGING.md).
- QEMU guests are no longer treated as sandbox detection hits, which is
  required for the WinBox gym.
