# VileRansomware — CTI, Detection & Recovery Pack

Independent reverse-engineering, detection engineering, and **file-recovery guidance** for **VileRansomware** — a Go-based Windows ransomware + infostealer that encrypts to the `.vile` extension and exfiltrates over a Discord webhook.

> **Most important file for defenders:** [`KEY_DISCLOSURE.md`](KEY_DISCLOSURE.md) — Vile uses a random per-run AES key with **no KDF** and **sends it in cleartext to Discord**. If you captured exfil traffic, a memory image, or the host has not rebooted, **files can be recovered without paying**.

---

## TL;DR findings

| # | Finding |
|---|---|
| 1 | **AES-256-CTR**, raw 32-byte CSPRNG key, **no KDF**; on-disk `[16-byte IV][ciphertext]`. Round-trip validated. |
| 2 | **Reboot = permanent loss.** The built-in decryptor only works while the original process lives; re-running generates a new key. Paying does not help after reboot. |
| 3 | **Discord webhook is the only C2.** No attacker-owned infrastructure exists; BTC wallet never funded. |
| 4 | **12-field exfil payload** to Discord includes the **encryption key**, host details, and stolen-file list. |
| 5 | **Cross-platform target extensions** (`.appimage`, `.squashfs`, `.ds_store`…) in a Windows PE suggest a planned ELF/macOS variant. |
| 6 | Recovery is viable via exfil capture, memory carve, or **intact Volume Shadow Copies** (no VSS destruction observed). |

---

## Repository layout

```
vile-ransomware-cti/
├── README.md                     ← you are here
├── KEY_DISCLOSURE.md             ← crypto scheme + recovery decision tree (START HERE)
├── INTELLIGENCE_REPORT.md        ← ICD-203 assessment
├── IOCs.md                       ← consolidated indicators
├── detections/
│   ├── yara/vile_ransomware.yar          ← detection + operator-pubkey clustering
│   ├── sigma/                            ← persistence, AMSI bypass, artifacts, encryption burst
│   ├── suricata/vile_discord_webhook.rules ← tiered by fidelity (TLS-inspection aware)
│   └── kql/vile_defender_sentinel.kql     ← Defender XDR / Sentinel
└── recovery/
    └── decrypt_vile.py           ← validated AES-256-CTR recovery harness
```

---

## Using the detection content

- **YARA** — file/endpoint scanning; `VileRansomware_Operator_PubKey_Cluster` is a hunting rule to find sibling samples.
- **Sigma** — convert to your SIEM with `sigma convert`. High-fidelity host rules (Startup LNK, AMSI DLL, artifacts) have negligible false-positive risk.
- **Suricata** — Tier 1 rules require TLS inspection; the JA3 rule is **low confidence** (generic Go stack) and should be correlated, not blocked on alone.
- **KQL** — drop straight into Defender XDR / Sentinel Advanced Hunting.

---

## Using the recovery harness

```bash
pip install cryptography

# Decrypt one file with a recovered key (dry-run first)
python3 recovery/decrypt_vile.py --key <64-hex-key> --file path/to/file.vile

# Recover a whole tree and write the originals
python3 recovery/decrypt_vile.py --key <64-hex-key> --dir C:/Users/victim --apply

# Probe candidate keys carved from a memory image
python3 recovery/decrypt_vile.py --keyfile candidate_keys.txt --file sample.vile --probe
```

The tool only **applies** a key you supply; it cannot guess keys. See `KEY_DISCLOSURE.md` for how to obtain the key.

---

## Responsible-use notes

- The Discord **webhook token is withheld** from this repo; it is an active credential and has been reported to Discord Trust & Safety.
- The recovery tool is incident-response tooling: it decrypts a victim's files using a key recovered from the **victim's own** system or traffic. It contains no capability to build or operate ransomware.
- Indicators reflect a single analyzed sample (SHA-256 `da8d89a2…20601`). Affiliate/variant builds may differ; validate against your own incident.

---

**TLP:CLEAR** · Author: [Yanky Wilson](https://github.com/yankywilson) · 2026-06-09
