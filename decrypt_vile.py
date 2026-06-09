#!/usr/bin/env python3
"""
decrypt_vile.py — VileRansomware (.vile) file recovery harness
================================================================

DEFENSIVE / INCIDENT-RESPONSE TOOL.

Decrypts files encrypted by VileRansomware, given the per-execution AES-256
key recovered from the victim's own memory image or exfiltration capture.
This tool CANNOT generate or guess keys; it only applies a key you already
have. See KEY_DISCLOSURE.md for how to recover the key.

Scheme (reverse-engineered, round-trip validated):
    cipher        : AES-256-CTR
    key           : raw 32 bytes (provided as 64-char hex)
    on-disk format: [16-byte IV][ciphertext]
    overhead      : exactly 16 bytes; no AEAD tag, no header

Usage:
    # single file
    python3 decrypt_vile.py --key <64-hex> --file path/to/file.vile

    # whole directory tree (writes recovered files alongside, strips .vile)
    python3 decrypt_vile.py --key <64-hex> --dir  C:/Users/victim --apply

    # try a list of candidate keys carved from memory against one sample
    python3 decrypt_vile.py --keyfile candidate_keys.txt --file sample.vile --probe

Requires: cryptography  (pip install cryptography)
"""

import argparse
import os
import sys

try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
except ImportError:
    sys.exit("Missing dependency: pip install cryptography")

IV_LEN = 16
HEX_KEY_LEN = 64  # 32 bytes


def decrypt_bytes(key: bytes, blob: bytes) -> bytes:
    """Apply AES-256-CTR with IV = first 16 bytes of the .vile blob."""
    iv, ct = blob[:IV_LEN], blob[IV_LEN:]
    cipher = Cipher(algorithms.AES(key), modes.CTR(iv), backend=default_backend())
    dec = cipher.decryptor()
    return dec.update(ct) + dec.finalize()


def looks_valid(plaintext: bytes) -> bool:
    """
    Heuristic sanity check for a successful decryption.
    Checks common file magics and high printable-ASCII ratio.
    """
    magics = (
        b"\x89PNG", b"PK\x03\x04", b"%PDF", b"\xff\xd8\xff",      # png zip pdf jpg
        b"\xff\xfe", b"\xef\xbb\xbf", b"GIF8", b"BM",             # utf16/utf8 bom, gif, bmp
        b"{\\rtf", b"\x50\x4b", b"\x1f\x8b", b"II*\x00", b"MM\x00*",
    )
    if plaintext[:4] in magics or plaintext[:3] in magics or plaintext[:2] in magics:
        return True
    sample = plaintext[:512]
    if not sample:
        return False
    printable = sum(1 for b in sample if 9 <= b <= 13 or 32 <= b <= 126)
    return printable / len(sample) > 0.85


def normalize_key(k: str) -> bytes:
    k = k.strip().lower()
    if len(k) != HEX_KEY_LEN or any(c not in "0123456789abcdef" for c in k):
        raise ValueError(f"Key must be {HEX_KEY_LEN} hex chars; got '{k[:12]}...'")
    return bytes.fromhex(k)


def recover_path(out_path: str) -> str:
    return out_path[:-5] if out_path.lower().endswith(".vile") else out_path + ".recovered"


def do_file(key: bytes, path: str, apply: bool):
    with open(path, "rb") as f:
        blob = f.read()
    if len(blob) <= IV_LEN:
        print(f"[skip] {path}: too small to be a .vile file")
        return
    pt = decrypt_bytes(key, blob)
    ok = looks_valid(pt)
    flag = "OK " if ok else "?? "
    print(f"[{flag}] {path}  (first8={pt[:8].hex()})")
    if apply:
        dst = recover_path(path)
        with open(dst, "wb") as f:
            f.write(pt)
        print(f"        -> wrote {dst}")


def do_probe(path: str, keys: list):
    with open(path, "rb") as f:
        blob = f.read()
    for k in keys:
        try:
            kb = normalize_key(k)
        except ValueError:
            continue
        pt = decrypt_bytes(kb, blob)
        if looks_valid(pt):
            print(f"[MATCH] key={k}  first8={pt[:8].hex()}")
            return k
    print("[----] no candidate key produced valid plaintext")
    return None


def main():
    ap = argparse.ArgumentParser(description="VileRansomware .vile recovery harness (defensive)")
    ap.add_argument("--key", help="64-char hex AES key recovered from memory/exfil")
    ap.add_argument("--keyfile", help="file of candidate hex keys, one per line (for --probe)")
    ap.add_argument("--file", help="single .vile file")
    ap.add_argument("--dir", help="directory tree to walk for .vile files")
    ap.add_argument("--apply", action="store_true", help="write recovered files (default is dry-run)")
    ap.add_argument("--probe", action="store_true", help="try candidate keys against one --file")
    args = ap.parse_args()

    if args.probe:
        if not (args.file and args.keyfile):
            sys.exit("--probe requires --file and --keyfile")
        with open(args.keyfile) as f:
            keys = [ln for ln in f.read().splitlines() if ln.strip()]
        do_probe(args.file, keys)
        return

    if not args.key:
        sys.exit("Provide --key (or use --probe with --keyfile)")
    key = normalize_key(args.key)

    if args.file:
        do_file(key, args.file, args.apply)
    elif args.dir:
        count = 0
        for root, _, files in os.walk(args.dir):
            for name in files:
                if name.lower().endswith(".vile"):
                    do_file(key, os.path.join(root, name), args.apply)
                    count += 1
        print(f"\nProcessed {count} .vile file(s). "
              f"{'Recovered files written.' if args.apply else 'Dry-run only; pass --apply to write.'}")
    else:
        sys.exit("Provide --file or --dir")


if __name__ == "__main__":
    main()
