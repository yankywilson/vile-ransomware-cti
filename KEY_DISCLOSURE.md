# Vile Ransomware — Key Disclosure & File Recovery Guidance

**Audience:** Incident responders, SOC analysts, and victims of VileRansomware (`.vile` extension).
**Purpose:** Document the encryption scheme and the conditions under which **victim files can be recovered without paying**.
**Status:** Crypto scheme fully reverse-engineered and **round-trip validated** against a live `.vile` artifact.

> **Bottom line up front:** Vile generates a per-execution AES key with **no key-derivation function** and **transmits that key in cleartext (inside TLS) to a Discord webhook**. If you captured the exfiltration traffic, a live memory image, or you have **not rebooted the host**, recovery is possible.

---

## 1. The encryption scheme

| Property | Value |
|---|---|
| Cipher | **AES-256-CTR** |
| Key | **Raw 32 bytes** from `crypto/rand` (CSPRNG) — **no KDF, no password, no salt** |
| Key scope | **One key per execution**, shared across all files in that run |
| IV | **Random 16 bytes** per file, from `crypto/rand` |
| On-disk format | `[ bytes 0–15: IV ][ bytes 16…N: AES-256-CTR ciphertext ]` |
| Integrity | **None** — no AEAD tag, no header, no footer, no padding |
| Overhead | Exactly **16 bytes** vs. original file |
| Original file | Deleted via `os.Remove` after the `.vile` file is written |

**What this means for recovery:** because there is no KDF, the 32-byte key is the *only* secret. If you recover those 32 bytes, every `.vile` file from that infection decrypts deterministically. The per-file IV is stored in the clear (first 16 bytes), so no IV recovery is needed.

---

## 2. Where the key lives — four recovery paths

Ordered by likelihood of success in a real incident.

### Path A — The host has NOT been rebooted (best case)
The key remains resident in the live malware process. Two options:

1. **Capture a memory image** of the running process (or full RAM) and carve the key (see §3).
2. The built-in "decryptor" UI will still work **only while the original process is alive** — but see the **critical warning in §4** before relying on it.

### Path B — You captured the exfiltration traffic
Vile POSTs the key to Discord on every infection. If you have **TLS-inspected egress** (proxy, NGFW with decryption, or a man-in-the-middle capture), the key is in the JSON body of the POST to the Discord webhook, in a field labeled **`Encryption Key`**. It is the 64-character hex string. Convert hex → 32 bytes and proceed to §3.

### Path C — Memory image / hibernation file / crash dump
Even after the process exits, the 32-byte key or its 64-char hex representation may persist in:
- `hiberfil.sys`
- A process crash dump
- Unallocated RAM in a full memory capture

Carve for the 64-character lowercase-hex pattern (see §3).

### Path D — Volume Shadow Copies (alternative, no key needed)
**In the analyzed sample, Vile did NOT run `vssadmin`, `wbadmin`, or `bcdedit`.** Shadow copies were not destroyed during detonation. **Check for intact VSS snapshots** before anything else:

```cmd
vssadmin list shadows
```

If snapshots predate the infection, restore the original files directly — no key required. *Verify on your own incident; affiliate builds may differ.*

---

## 3. Recovering the key from memory or a capture

The key appears in two forms:

| Form | Pattern | Length |
|---|---|---|
| Raw key | 32 arbitrary bytes | 32 bytes |
| Hex key (`encKeyHex`) | `^[0-9a-f]{64}$` | 64 chars |
| Victim ID (`victimID`) | `^[0-9a-f]{32}$` | 32 chars (helps confirm you found the right run) |

**Carve the hex key from a memory image:**

```bash
# Pull candidate 64-char hex strings from a raw memory image
strings -a memory.raw | grep -oE '\b[0-9a-f]{64}\b' | sort -u > candidate_keys.txt
```

Each candidate is a possible AES key. Test each against one `.vile` file (the recovery harness in `/recovery` does this automatically). The correct key produces a valid, well-formed plaintext (e.g., a recognizable file magic such as `89 50 4E 47` for PNG, `FF FE` BOM for a UTF-16 text file, etc.).

---

## 4. ⚠️ CRITICAL: the built-in "decryptor" is a trap on reboot

Vile drops `vile_Decryptor.lnk` on the Desktop and in the Startup folder. **This is NOT a real decryptor.** Reverse engineering of `main.handleDecrypt` confirms:

- The "decryptor" compares the entered key against the key held **in memory** (`main.encKeyHex`).
- It only functions **while the original malware process is still running**.
- The shortcut simply **re-launches the malware**, which calls `main.init.0` and **generates a brand-new random key**, overwriting the old one.

**Consequence:** if the victim reboots (or kills the process) *before* recovering the key, the original key is **gone forever**. At that point **even paying the ransom cannot recover the files**, because the operator never possessed a copy derived from anything — the key was random and is now lost.

> **Operational guidance:** If you arrive at a live, un-rebooted Vile infection, **capture memory FIRST**. Do not reboot. Do not run the shortcut. The key is only retrievable while the process lives or its memory persists.

---

## 5. Decryption procedure (validated)

Once you have the 32-byte key:

1. For each `.vile` file: read the file.
2. `IV = file[0:16]`
3. `ciphertext = file[16:]`
4. `plaintext = AES-256-CTR(key, IV).decrypt(ciphertext)`
5. Write `plaintext` to the original filename (strip the `.vile` suffix).

A ready-to-run, validated harness is provided in [`/recovery/decrypt_vile.py`](recovery/decrypt_vile.py). It accepts a hex key, auto-detects the IV split, and can batch-process an entire directory tree.

### Validation evidence
This methodology was confirmed by decrypting a real `.vile` artifact recovered from a sandbox detonation:

- **Recovered key (sandbox detonation):** `6dbfd845a04d48249ed54266e9df0f8e900b8644472f6636eadf049d20fd52f4`
- **Test file:** an encrypted `desktop.ini`
- **First plaintext bytes:** `ff fe 0d 00 0a 00 5b 00` → UTF-16 LE BOM + CRLF + `[`
- **Result:** decrypted to a valid `[.ShellClassInfo]` Windows `desktop.ini`. ✅

*(The key above only decrypts files from that one sandbox run; it is published as a worked example, not a master key. Vile uses a fresh random key every execution.)*

---

## 6. Recovery decision tree

```
Is the infected host still running and NOT rebooted?
├── YES → Capture memory NOW. Carve key (§3). Decrypt (§5). DO NOT reboot.
└── NO
    ├── Do you have TLS-inspected egress logs from the infection window?
    │   └── YES → Extract "Encryption Key" from the Discord webhook POST. Decrypt (§5).
    ├── Do you have a memory image / hiberfil.sys / crash dump?
    │   └── YES → Carve 64-char hex key (§3). Decrypt (§5).
    ├── Are Volume Shadow Copies intact? (vssadmin list shadows)
    │   └── YES → Restore from VSS. No key needed (§4 Path D).
    └── NONE of the above → Files are likely unrecoverable. DO NOT pay:
        the operator cannot decrypt either (random per-run key, now lost).
```

---

## 7. Why paying does not help

This is the most important message to give a victim. Because the key is:
- **Randomly generated per execution**, and
- **Held only in the victim's own process memory**, and
- **Destroyed on reboot / re-run**,

…the operator's Discord channel only receives a *copy* of the key **if the exfil POST succeeded during that run**. If the host was offline, isolated, or the POST failed, **no one — not even the attacker — has the key.** Recovery is a forensics problem, not a payment problem.

---

*Defensive disclosure. This document enables victims to recover their own data using keys captured from their own systems or network. It contains no capability to build or operate ransomware.*
