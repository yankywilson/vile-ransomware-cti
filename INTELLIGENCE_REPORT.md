# Intelligence Assessment — VileRansomware

**Report ID:** VILE-CTI-2026-0609
**Date:** 2026-06-09 | **Classification:** TLP:CLEAR
**Author:** Yanky Wilson — independent CTI (github.com/yankywilson)
**Subject:** Reverse-engineering and defensive characterization of VileRansomware, a Go-based ransomware/infostealer

---

## Key Judgments

- We assess **with high confidence** that VileRansomware encrypts victim files using **AES-256-CTR with a single, randomly generated 256-bit key per execution and no key-derivation function**. This judgment is based on full reverse engineering of the key-generation and encryption routines and a successful round-trip decryption of a live `.vile` artifact.

- We assess **with high confidence** that the malware's **built-in "decryptor" is non-functional after a reboot or process termination**, because the key exists only in process memory and is regenerated on each run. **Victims who reboot before key capture cannot recover files even by paying**, as no party retains a usable key. This is the single most important finding for victim guidance.

- We assess **with high confidence** that Vile uses a **Discord webhook as its sole command-and-control/exfiltration channel** and possesses **no attacker-owned network infrastructure**. Host- and fingerprint-based infrastructure hunting (Censys, Netlas, Hunt.io, Shodan) returned no operator-controlled servers — a property of the design, not a collection gap.

- We assess **with moderate confidence** that the campaign became active on or about **2026-04-27**, based on two independent indicators: the first public AV/YARA detection (THOR) and the creation timestamp encoded in the Discord webhook ID.

- We assess **with low confidence** any attribution to a named actor. The developer build path leaks the local username **`urija`**, but no online footprint corroborates a nexus; the leaked artifact functions only as a clustering aid.

- The exfiltrated cleartext encryption key (transmitted inside TLS to Discord) and intact Volume Shadow Copies create **realistic, validated recovery paths** for incident responders. See `KEY_DISCLOSURE.md`.

---

## Scope and sourcing

This assessment is based on **first-hand reverse engineering** in an air-gapped FLARE-VM environment (Ghidra static analysis), dynamic detonation telemetry (Joe Sandbox), full PCAP review, and a validated cryptographic round-trip test. Public corroboration was drawn from MalwareBazaar, VirusTotal, and Nextron/THOR. The prior Threatray family report (ref `987de1a1-2a20-4aad-bfbd-6ff5a795d3ea`) was no longer publicly retrievable as of 2026-06-09.

This is characterized as an **independent deep-dive analysis of a known-but-under-documented family**, not a new discovery. Net-new contributions over public reporting: full cryptographic scheme reversal, the reboot-invalidates-decryptor flaw, the complete 12-field exfil payload map, the cross-platform target-extension finding, and round-trip-validated recovery tooling.

---

## Technical summary

### Identity
Statically-linked **Go 1.26.1** Windows PE64, ~8.97 MB. SHA-256 `da8d89a2…20601`. AV consensus: `Trojan-Ransom.Win64.Agent` / `Vile` (VirusTotal 51/71).

### Encryption (high confidence)
| Element | Finding |
|---|---|
| Cipher | AES-256-CTR |
| Key | 32 bytes from `crypto/rand`; **no KDF**; fresh per run |
| IV | 16 random bytes per file, prepended |
| On-disk | `[16-byte IV][ciphertext]`; no AEAD, no header; +16 bytes overhead |
| Original | deleted after encryption (`os.Remove`) |

`ChaCha20/HPKE/X25519/HKDF` primitives are present **only** in the Go TLS stack for webhook transport, not file encryption.

### Decryptor flaw (high confidence)
`main.handleDecrypt` validates the user-entered key against the **in-memory** `encKeyHex` and decrypts only while the original process lives. The dropped `vile_Decryptor.lnk` re-launches the encryptor, which generates a **new** key — destroying the original. Net effect: **reboot = permanent loss**, payment notwithstanding.

### Exfiltration (high confidence)
`main.sendDiscordWebhook` POSTs a 12-field JSON embed to a hardcoded (base64-decoded) Discord webhook, including hostname, username, computer name, local IP, file count, total size, sample filenames, and **the AES key in cleartext**. A dual-mode branch appends a per-stolen-file embed. Wire capture confirmed the POST was sent and server-accepted.

### Targeting (high confidence)
`main.encryptTargetFiles` walks `%USERPROFILE%` recursively (fallback `C:\Users\<user>`), excluding its own binary, prior `.vile` files, the ransom note, and 7 substring-matched directories (entry [0] = `\Windows\`). It encrypts files whose lowercased extension hits a ~24-entry map. Scope is **user profile only** — no network shares, removable media, or system directories. The extension list includes Linux/macOS-only types, indicating a cross-platform build template.

### Stealer + evasion
Browser credential theft (Firefox `key4.db`/`logins.json`, Chrome `trusted_vault.pb`, Edge); AMSI bypass via `JSAMSIProvider32/64.dll` dropped to `%TEMP%`; double-extortion staging via `createZipFromUserFiles` (GoFile path present, not observed on wire).

### Infrastructure (high confidence — negative)
Sole C2/exfil is a Discord webhook (ID `1498143909962846239`, created 2026-04-27). No attacker-owned servers. BTC ransom address `bc1q9mgz…` has **never received funds**. The JA3/JA4 fingerprints are the generic Go 1.24+ client stack and provide no reliable clustering.

---

## Recovery posture (for IR teams)

Validated recovery paths, in priority order:
1. **Un-rebooted host** → capture memory immediately, carve key, decrypt. Do not reboot or run the shortcut.
2. **TLS-inspected egress** → extract the cleartext key from the Discord POST body.
3. **Memory image / hiberfil / crash dump** → carve the 64-char hex key.
4. **Volume Shadow Copies** → no VSS-destruction commands were observed; snapshots may be intact.

Full procedure and tooling: `KEY_DISCLOSURE.md` and `/recovery/decrypt_vile.py`.

---

## Actions taken

- Live operator Discord webhook (`1498143909962846239`) reported to Discord Trust & Safety for takedown; webhook token withheld from public materials as an active credential.
- IOCs and detection content published (this repository) for community defensive use.

---

## Confidence and gaps

| Judgment | Confidence | Basis |
|---|---|---|
| Crypto scheme | High | Reversed + round-trip validated |
| Decryptor reboot flaw | High | Reversed (`main.handleDecrypt`, `main.init.0`) |
| Discord-only C2 | High | PCAP SNI sweep exhaustive; no server found across 4 tools |
| Campaign start ~2026-04-27 | Moderate | THOR detection + webhook snowflake, independent |
| Single operator / sample scope | Low–Moderate | No sibling samples observed; clustering search gated |
| Actor attribution | Low | `urija` build leak has no corroborated online nexus |

**Collection gaps:** victim count and geography (reside in the operator's private Discord channel); operator Discord account identity (only Discord can resolve webhook→account); sibling-sample clustering (requires paid VT Intelligence/Retrohunt).

---

*Analytic standards: this assessment applies ICD-203 confidence and probability conventions. Judgments are the author's independent analysis and are subject to revision as new samples or telemetry emerge.*
