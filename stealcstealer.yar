// StealcStealer family rules. Traits the code needs whatever the build.

rule StealcStealer_family_protocol_strings
{
    meta:
        author = "somesota"
        description = "StealcStealer family: plaintext loader protocol keys, PowerShell loader command and builder path"
        date = "2026-12-03"
        version = "1"
        level = "family"
        sample_sha256 = "33a52c9e27031402596eb6fa9e62bcfcfb81a77696cca2fa23f1602bfdc5ba93"
        confidence = "medium"
        reference = "StealcStealer report, Detection and hunting, anchors A4 A5"
    strings:
        // A4: plaintext JSON keys of the loader exchange (not in the encrypted string table)
        $k1 = "loader_id" fullword
        $k2 = "set_load" fullword
        // A4: PowerShell loader command, note the truncated parameter name
        $ps = "iwr -UseBasicParsin " 
        // A4: plaintext collection flags
        $f1 = "steal_foxmail" fullword
        $f2 = "steal_winscp" fullword
        // A5: builder path in an nlohmann assert string, UTF-16
        $b = "C:\\builder_v3\\build\\json.h" wide
    condition:
        // MZ header, size bound; all three A4 strings plus either collection flag pair or the builder path
        uint16(0) == 0x5A4D and filesize < 5MB and $k1 and $k2 and $ps and (($f1 and $f2) or $b)
}

rule StealcStealer_family_cis_lang_hwid_lcg
{
    meta:
        author = "somesota"
        description = "StealcStealer family: CIS language exit switch plus the folded HWID LCG"
        date = "2026-12-03"
        version = "1"
        level = "family"
        sample_sha256 = "33a52c9e27031402596eb6fa9e62bcfcfb81a77696cca2fa23f1602bfdc5ba93"
        confidence = "medium"
        reference = "StealcStealer report, Detection and hunting, anchors A1 A3"
    strings:
        // A1: GetUserDefaultLangID, sub-chain for 0x419 0x422 0x423 0x43F 0x443, ExitProcess; wildcards on RIP displacements and jumps
        $a1 = { FF 15 ?? ?? ?? ?? 0F B7 C8 81 E9 19 04 00 00 74 ?? 83 E9 09 74 ?? 83 E9 01 74 ?? 83 E9 1C 74 ?? 83 F9 04 75 ?? 33 C9 FF 15 }
        // A3: HWID LCG, compiler-folded constants (M squared and derived), wildcards on stack offsets
        $a3 = { 69 8D ?? ?? ?? ?? 0B A3 14 00 8D 81 AF 8A BD 96 89 45 ?? 69 C1 0B A3 14 00 2D CC 12 24 6A 66 89 45 ?? 69 C1 79 02 8F E1 48 8B CB 2D 15 28 B7 68 66 89 45 ?? 69 C0 0B A3 14 00 2D 51 75 42 69 }
        // A3 loose: multiplier 0x14A30B in an imul with the addend or its folded inverse, tolerant of other layouts
        $a3l = { 69 ?? ?? ?? ?? ?? 0B A3 14 00 }
        $a3k1 = { AF 8A BD 96 }
        $a3k2 = { 51 75 42 69 }
    condition:
        // PE, size bound; language switch together with the strict LCG or the loose multiplier and a constant
        uint16(0) == 0x5A4D and filesize < 5MB and $a1 and ($a3 or ($a3l and ($a3k1 or $a3k2)))
}

rule StealcStealer_family_lfsr_temp_names
{
    meta:
        author = "somesota"
        description = "StealcStealer family: 16-bit LFSR generator of 12-letter ProgramData temporary names (index mod 31)"
        date = "2026-12-03"
        version = "1"
        level = "family"
        sample_sha256 = "33a52c9e27031402596eb6fa9e62bcfcfb81a77696cca2fa23f1602bfdc5ba93"
        confidence = "medium"
        reference = "StealcStealer report, Detection and hunting, anchor A10"
    strings:
        // A10 loose: tap chain (shr 2, xor, shr 1, xor); registers nibble-wildcarded
        $taps = { C1 E? 02 33 ?? D1 E? 33 ?? }
        // A10: reciprocal magic for unsigned /31 (generic alone, specific with the taps)
        $magic = { 4? B? 11 42 08 21 84 10 42 08 }
        // A10: imul by 31 for the modulo
        $mod31 = { 4? 6B ?? 1F }
    condition:
        // PE, size bound; taps within 64 bytes before the magic, imul 31 within 96 bytes after it
        uint16(0) == 0x5A4D and filesize < 5MB and
        for any i in (1..#magic) : ($taps in (@magic[i]-64..@magic[i]) and $mod31 in (@magic[i]..@magic[i]+96))
}
