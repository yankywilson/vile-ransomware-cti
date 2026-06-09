/*
    VileRansomware (.vile) detection + clustering rules
    Defensive use. Tested against:
      SHA256 da8d89a25d0edc6186a9e70bca59e37a25b1f4ab84966ed1e4b9aa35d2c20601
    Author : Yanky Wilson  (github.com/yankywilson)
    Date   : 2026-06-09
*/

import "pe"

rule VileRansomware_Go_Encryptor
{
    meta:
        description     = "Detects VileRansomware Go encryptor/stealer (.vile)"
        family          = "VileRansomware"
        threat          = "ransomware,stealer"
        reference       = "github.com/yankywilson/vile-ransomware-cti"
        hash            = "da8d89a25d0edc6186a9e70bca59e37a25b1f4ab84966ed1e4b9aa35d2c20601"
        tlp             = "CLEAR"
        date            = "2026-06-09"

    strings:
        // Ransom GUI strings resolved from the decryptor (main.handleDecrypt)
        $gui1 = "Invalid key!" ascii
        $gui2 = "Decryption canceled." ascii
        $gui3 = "Your files have been successfully decrypted." ascii

        // Discord exfil marker (main.sendDiscordWebhook content field)
        $exf1 = "vile RANSOMWARE - NEW VICTIM" ascii

        // Dropped artifact / persistence names
        $art1 = "VILE_README.txt" ascii
        $art2 = "vile_Decryptor" ascii
        $art3 = "vile_deadlines.json" ascii
        $art4 = "vile_user_files.zip" ascii

        // AMSI bypass DLLs dropped to %TEMP%
        $amsi1 = "JSAMSIProvider32.dll" ascii
        $amsi2 = "JSAMSIProvider64.dll" ascii

        // Developer build-path OPSEC leak (clustering)
        $dev1 = "C:/Users/urija/Downloads/vile.go" ascii

        // Go main package function names (matches THOR SUSP_Go_Binary_Function_Name_Oct24 territory)
        $fn1 = "main.encryptTargetFiles" ascii
        $fn2 = "main.sendDiscordWebhook" ascii
        $fn3 = "main.handleDecrypt" ascii
        $fn4 = "main.createZipFromUserFiles" ascii

    condition:
        uint16(0) == 0x5A4D and
        filesize > 5MB and filesize < 20MB and
        (
            2 of ($gui*) or
            $exf1 or
            2 of ($art*) or
            any of ($amsi*) or
            $dev1 or
            2 of ($fn*)
        )
}

rule VileRansomware_Operator_PubKey_Cluster
{
    meta:
        description = "Clusters Vile samples sharing the embedded operator public key"
        family      = "VileRansomware"
        note        = "Pivot/hunting rule. The pubkey is an operator-clustering anchor, NOT the file key."
        reference   = "github.com/yankywilson/vile-ransomware-cti"
        date        = "2026-06-09"

    strings:
        // 64-char hex operator public key found in .rodata
        $pubkey = "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4b70e0cbd" ascii

    condition:
        uint16(0) == 0x5A4D and $pubkey
}

rule VileRansomware_TargetExt_Template
{
    meta:
        description = "Detects Vile's distinctive cross-platform target-extension list (incl. Linux/macOS exts in a Windows PE)"
        family      = "VileRansomware"
        note        = "Linux/macOS extensions in a Windows binary suggest a cross-platform build template / planned ELF or Mach-O variant"
        reference   = "github.com/yankywilson/vile-ransomware-cti"
        date        = "2026-06-09"

    strings:
        $e1 = ".appimage" ascii   // Linux
        $e2 = ".squashfs" ascii   // Linux
        $e3 = ".ds_store" ascii   // macOS
        $e4 = ".farbfeld" ascii   // Linux (suckless)
        $e5 = ".sas7bdat" ascii
        $e6 = ".sas7bcat" ascii
        $e7 = ".uproject" ascii
        $e8 = ".plantuml" ascii

    condition:
        uint16(0) == 0x5A4D and 5 of them
}
