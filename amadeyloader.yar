// AmadeyLoader rules. Family confidence: medium (the family is a hypothesis built from
// code, string scheme and protocol similarity; no second build was compared, so cross-build
// validity of every anchor is an inference).

import "pe"

rule AmadeyLoader_family_string_scheme_rc4
{
    meta:
        author = "somesota"
        description = "Amadey-like downloader bot: string-decoding alphabet and routine, RC4 key schedule, plus task-handler traits"
        date = "2026-11-28"
        version = "1"
        level = "family"
        sample_sha256 = "dce69e096e6b7a54db14431f5208870070503e1961e3f9912c6bbc42fd43ac55"
        confidence = "medium"
        reference = "AmadeyLoader report, Detection and hunting, anchors D1 A1a A1b A2a A2b A3 A5 A7a D6 D7 D8 D9"
        tags = "family"

    strings:
        // D1: 63-char alphabet (a-z A-Z 0-9 space) used by the string decoder, with its NUL
        $d1 = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \x00"
        // A1a: decode step idx(c)+63-idx(key) with unsigned div; addresses wildcarded
        $a1a = { 83 C8 FF 83 3D ?? ?? ?? ?? 10 BE ?? ?? ?? ?? 8B CB 0F 43 35 ?? ?? ?? ?? 2B C8 8D 04 0A 33 D2 F7 F3 }
        // A1b: alnum-or-space test on the decoded text
        $a1b = { 85 C0 75 2D 8B 4F 14 8B C7 83 F9 10 72 02 8B 07 80 3C 30 20 74 1B }
        // A2a: RC4 KSA init with K[i mod keylen] and first swap step; addresses wildcarded
        $a2a = { 83 FF 10 88 9B ?? ?? ?? ?? 8B C3 B9 ?? ?? ?? ?? 0F 43 0D ?? ?? ?? ?? 99 F7 FE 8A 04 0A 88 83 ?? ?? ?? ?? 43 81 FB 00 01 00 00 7C D4 }
        // A2b: RC4 swap loop
        $a2b = { 8A 96 ?? ?? ?? ?? 0F B6 86 ?? ?? ?? ?? 03 F8 0F B6 CA 03 F9 81 E7 FF 00 00 80 79 08 4F 81 CF 00 FF FF FF 47 8A 87 ?? ?? ?? ?? 88 86 ?? ?? ?? ?? 46 88 97 ?? ?? ?? ?? 81 FE 00 01 00 00 7C C1 }
        // A3: task record length checks 7 / 8 / 10 / 11, gaps for the handler bodies
        $a3 = { 83 F8 07 0F 82 ?? ?? ?? ?? 83 C0 F9 [60-110] 83 F8 08 0F 82 ?? ?? ?? ?? 83 C0 F8 [50-100] 83 F8 0A 0F 82 ?? ?? ?? ?? 83 C0 F6 [100-180] 83 FE 0B 0F 82 ?? ?? ?? ?? 8D 48 F5 }
        // A5: bot id digit filter, unrolled 0..9 compares
        $a5 = { 83 F8 01 75 09 80 39 30 0F 84 ?? ?? ?? ?? 83 FF 10 8D 4D D8 0F 43 CE 83 F8 01 75 09 80 39 31 0F 84 ?? ?? ?? ?? }
        // A7a: tunnel frame-type check
        $a7a = { 3A 05 ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 8B 5D E8 8B 75 E0 8B 7D E4 68 E0 07 00 00 }
        // D6, D7: download decode marker and Expand-Archive command text
        $d6 = "01--E\x00"
        $d7 = "powershell -Command Expand-Archive -Path '" 
        // D8, D9: backdoor admin account commands, VNC block
        $d8 = "net localgroup \"Administrators\" \"" 
        $d9 = { 31 31 31 00 22 00 00 00 21 00 00 00 2D 2D 2D 00 35 31 32 30 00 00 00 00 76 6E 63 2E 65 78 65 00 }

    condition:
        // PE, bounded size; alphabet, one decoder pattern, one RC4 pattern and two task-handler traits
        uint16(0) == 0x5A4D and filesize < 2MB and pe.is_32bit() and
        $d1 and ($a1a or $a1b) and ($a2a or $a2b) and
        2 of ($a3, $a5, $a7a, $d6, $d7, $d8, $d9)
}

rule AmadeyLoader_behavior_backdoor_admin_account
{
    meta:
        author = "somesota"
        description = "Creates a local administrator account through net user, net localgroup and WMIC commands built from fixed fragments"
        date = "2026-11-28"
        version = "1"
        level = "behavior"
        sample_sha256 = "dce69e096e6b7a54db14431f5208870070503e1961e3f9912c6bbc42fd43ac55"
        confidence = "high"
        reference = "AmadeyLoader report, Detection and hunting, anchor D8"
        tags = "behavior, account_manipulation"

    strings:
        // D8: command fragments; the NUL on " /add removes the match inside " /add /y
        $n1 = "net user \"\x00"
        $n2 = "\" /add\x00"
        $n3 = "net localgroup \"Administrators\" \"\x00"
        $w1 = "WMIC USERACCOUNT WHERE \"Name = '\x00"
        $w2 = "'\" SET PasswordExpires=FALSE\x00"
        $w3 = "'\" SET Passwordchangeable=FALSE\x00"

    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and 5 of them
}

rule AmadeyLoader_behavior_hidden_vnc_and_download_unpack
{
    meta:
        author = "somesota"
        description = "Hidden VNC component launch block and archive expansion by PowerShell for downloaded payloads"
        date = "2026-11-28"
        version = "1"
        level = "behavior"
        sample_sha256 = "dce69e096e6b7a54db14431f5208870070503e1961e3f9912c6bbc42fd43ac55"
        confidence = "medium"
        reference = "AmadeyLoader report, Detection and hunting, anchors D6 D7 D9"
        tags = "behavior, ingress_tool_transfer"

    strings:
        // D9: "111" quote "!" "---" "5120" "vnc.exe" constants in one block
        $d9 = { 31 31 31 00 22 00 00 00 21 00 00 00 2D 2D 2D 00 35 31 32 30 00 00 00 00 76 6E 63 2E 65 78 65 00 }
        // D7: Expand-Archive command text
        $d7a = "powershell -Command Expand-Archive -Path '\x00"
        $d7b = "' -DestinationPath '\x00"
        // D6: download decode marker
        $d6 = "01--E\x00"

    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and $d9 and $d7a and $d7b and $d6
}

rule AmadeyLoader_behavior_socks5_tunnel
{
    meta:
        author = "somesota"
        description = "Reverse proxy over TCP: stream open sends a fixed SOCKS5 success reply after a frame type check"
        date = "2026-11-28"
        version = "1"
        level = "behavior"
        sample_sha256 = "dce69e096e6b7a54db14431f5208870070503e1961e3f9912c6bbc42fd43ac55"
        confidence = "medium"
        reference = "AmadeyLoader report, Detection and hunting, anchors A7a A7b D11"
        tags = "behavior, proxy"

    strings:
        // A7a: tunnel frame-type check
        $a7a = { 3A 05 ?? ?? ?? ?? 0F 85 ?? ?? ?? ?? 8B 5D E8 8B 75 E0 8B 7D E4 68 E0 07 00 00 }
        // A7b: stream open, sends the SOCKS5 reply
        $a7b = { FF 77 04 FF 37 6A 0A FF 35 ?? ?? ?? ?? E8 ?? ?? ?? ?? 83 C4 18 }
        // D11: SOCKS5 reply bytes (generic, only in combination)
        $d11 = { 05 00 00 01 00 00 00 00 00 00 }
    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and $a7a and $a7b and $d11
}

// Campaign rules with per-build values.

rule AmadeyLoader_campaign_dce69e096e6b_build_config
{
    meta:
        author = "somesota"
        description = "Build-specific config block (string-decoding key, RC4 key doubling as mutex, build id) and key-dependent encoded protocol literals"
        date = "2026-11-28"
        version = "1"
        level = "campaign"
        sample_sha256 = "dce69e096e6b7a54db14431f5208870070503e1961e3f9912c6bbc42fd43ac55"
        confidence = "high"
        reference = "AmadeyLoader report, Detection and hunting, anchors D3 D4 D5"
        tags = "campaign"

    strings:
        // D4: config block order: string key, 4 NULs, RC4 key, 4 NULs, build id (per-build values)
        $d4 = { 61 34 32 63 66 39 34 61 36 30 39 38 31 30 64 30 33 38 64 64 30 63 61 30 64 30 33 30 66 66 65 66 00 00 00 00 35 39 32 64 65 62 36 31 37 64 65 37 34 35 64 64 37 34 37 61 38 39 36 63 32 30 64 31 37 64 30 66 00 00 00 00 35 34 65 36 34 65 00 00 }
        // D3: encoded field-name slots (key-dependent)
        $d3 = "aPH8\x00\x00\x00\x00dgD8\x00\x00\x00\x00cVH8\x00\x00\x00\x00bWD8"
        // D5: encoded protocol literals (key-dependent)
        $d5a = "cWHahu=="
        $d5b = "JgMwfVJ9"
        $d5c = "PWElhhTx"

    condition:
        uint16(0) == 0x5A4D and filesize < 2MB and $d4 and $d3 and 2 of ($d5a, $d5b, $d5c)
}
