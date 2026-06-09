# VileRansomware — Indicators of Compromise

**Family:** VileRansomware (Go ransomware + infostealer)
**Last updated:** 2026-06-09 | **TLP:CLEAR**

## File / host

| Type | Value | Note |
|---|---|---|
| SHA-256 | `da8d89a25d0edc6186a9e70bca59e37a25b1f4ab84966ed1e4b9aa35d2c20601` | Analyzed sample |
| MD5 | `2d36014c028d86c3580a6ceb8237e601` | |
| File size | `9,404,416` bytes (~8.97 MB) | Statically-linked Go PE64 |
| Go version | `1.26.1` | Wire confirms X25519MLKEM768 (Go 1.24+) |
| Go Build ID | `MBOy4tl1N5K8eLuflZl2/CPHKvwhTcAtLgYcNSvgS/p5KTy2ezwrf1HO91TXW-/upzCCHIQl0ojaWFQLqMu` | Clustering anchor |
| Build path | `C:/Users/urija/Downloads/vile.go` | Dev OPSEC leak (local username `urija`) |
| Operator pubkey | `b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4b70e0cbd` | .rodata; clustering, NOT the file key |
| Encrypted ext | `.vile` | |
| Ransom note | `VILE_README.txt` | |
| Persistence | `vile_Decryptor.lnk` (Desktop + Startup) | Lure; re-launches malware |

## Dropped artifacts

| Path | File |
|---|---|
| `%AppData%\Roaming\` | `vile_deadlines.json` |
| `%TEMP%\` | `vile_icon.ico`, `vile_user_files.zip` |
| `%TEMP%\` | `JSAMSIProvider32.dll`, `JSAMSIProvider64.dll` (AMSI bypass) |

## Credential-theft targets

| App | Artifact |
|---|---|
| Firefox | `key4.db`, `logins.json` (profile `*.default-release`) |
| Chrome | `trusted_vault.pb` |
| Edge | credential store |

## Network

| Type | Value | Note |
|---|---|---|
| Discord webhook IP | `162.159.136.232:443` | Cloudflare/Discord edge — **not attacker-owned** |
| Webhook ID | `1498143909962846239` | Created 2026-04-27 UTC (snowflake) |
| Webhook token | `[REDACTED — active credential; reported to Discord T&S]` | Full token withheld from public repo |
| Dropbox | `162.125.72.0/24` (range) | Cosmetic assets `vilewall.png`, `vileicon.ico` |
| GoFile | — | Code path present (`createZipFromUserFiles`); **not observed on wire** |
| JA3 | `03117a8ed39ef02427ebbc39f121275c` | **Generic Go 1.24+ client** — low specificity |
| JA4 | `t13d1312h2_f57a46bbacb6_ab7e3b40a677` | Go 1.24+ PQ hybrid |

## GUI / behavioral strings

| String | Source |
|---|---|
| `vile RANSOMWARE - NEW VICTIM` | Discord exfil content field |
| `Invalid key!` | Decryptor UI |
| `Decryption canceled.` | Decryptor UI |
| `Your files have been successfully decrypted.` | Decryptor UI |

## Target extensions (24 observed, 9-char)

```
.markdown .gnumeric .afdesign .topojson .htaccess .htpasswd
.appimage .keystore .asciidoc .mustache .eslintrc .plantuml
.screenrc .rakutest .sas7bdat .sas7bcat .sqlitedb .squashfs
.uproject .workflow .circleci .lockfile .ds_store .farbfeld
```
**Note:** `.appimage`, `.squashfs`, `.farbfeld`, `.htaccess`, `.htpasswd` (Linux) and `.ds_store` (macOS) in a Windows PE indicate a **cross-platform build template** or planned ELF/Mach-O variants.

## Excluded directories (7 total)

`\Windows\` confirmed as entry [0]; case-insensitive substring match against full path. Targeting scope is **`%USERPROFILE%` only** (no network shares, removable, or system dirs).

## Public references

- MalwareBazaar: first seen 2026-05-12 18:48 UTC, reporter **Threatray**, sig `Vile`
- VirusTotal: 51/71, `Trojan-Ransom.Win64.Agent`, community score −55
- THOR/Nextron YARA: `SUSP_Go_Binary_Function_Name_Oct24` (Florian Roth), first detection 2026-04-27 05:02
- BTC: `bc1q9mgz97m0j4vtutjqq966vmj785tsr38nvafwxm` (P2WPKH, **never funded — 0 BTC received**)
