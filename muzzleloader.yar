// MuzzleLoader family rules. Anchors: report "Detection and hunting" and Appendix YARA anchors (A1, A2, A6).

rule MuzzleLoader_family_string_decryptor_api_hash
{
    meta:
        author = "somesota"
        description = "Zig-built loader: inlined per-string AES-256-CTR decryptor prologue plus DJB2 (seed 0x1505) module and export hashing"
        date = "2026-12-02"
        version = "1"
        level = "family"
        sample_sha256 = "05e750c0cf9b2d416712ce54b7a8cf20660627de48645f55ad0014d04a267b80"
        confidence = "medium"
        reference = "MuzzleLoader report, Detection and hunting, anchors A1 A2"
    strings:
        // A1: string decryptor prologue loading the 32-byte key base (3 copies); RIP displacements wildcarded, key base itself is per-build and excluded
        $a1 = { 41 8b 39 0f 10 05 ?? ?? ?? ?? 48 8d 8d ?? ?? ?? ?? 0f 29 41 10 0f 10 05 ?? ?? ?? ?? 0f 29 01 89 79 20 6a 24 5a }
        // A2: DJB2 module-name hash loop (h = h*0x21 + c, seed 0x1505, case-folded), registers wildcarded
        $a2 = { be 05 15 00 00 31 ff 49 39 fa 74 ?? 41 0f b6 1c 7b 44 8d 73 bf 41 89 df 41 80 cf 20 41 80 fe 1a 45 0f b6 f7 44 0f 43 f3 6b de 21 }
        // A2 variant: export-name DJB2 loop of the second resolver
        $a2b = { b8 05 15 00 00 0f b6 11 85 d2 74 ?? 6b c0 21 01 d0 48 ff c1 eb ?? }
    condition:
        // PE of loader size; decryptor prologue and at least one hash loop (generator-level code, so both needed)
        uint16(0) == 0x5a4d and filesize < 2MB and $a1 and ($a2 or $a2b)
}

rule MuzzleLoader_family_download_container_footer
{
    meta:
        author = "somesota"
        description = "Loader that routes a downloaded body by a trailing container footer (magic 0xD1D2) next to the DJB2 API resolver"
        date = "2026-12-02"
        version = "1"
        level = "family"
        sample_sha256 = "05e750c0cf9b2d416712ce54b7a8cf20660627de48645f55ad0014d04a267b80"
        confidence = "medium"
        reference = "MuzzleLoader report, Detection and hunting, anchors A2 A6"
    strings:
        // A6: size check (>= 0xe) then compare of the last 4 bytes with 0x0000d1d2, ModRM/SIB wildcarded
        $a6 = { 48 83 ?? 0e 72 ?? 81 ?? ?? fc d2 d1 00 00 75 ?? 0f b7 ?? ?? f4 }
        // A2: DJB2 module-name hash loop, as in the first rule
        $a2 = { be 05 15 00 00 31 ff 49 39 fa 74 ?? 41 0f b6 1c 7b 44 8d 73 bf 41 89 df 41 80 cf 20 41 80 fe 1a 45 0f b6 f7 44 0f 43 f3 6b de 21 }
        $a2b = { b8 05 15 00 00 0f b6 11 85 d2 74 ?? 6b c0 21 01 d0 48 ff c1 eb ?? }
    condition:
        // footer compare alone is short, so it must sit with a DJB2 loop
        uint16(0) == 0x5a4d and filesize < 2MB and $a6 and ($a2 or $a2b)
}

// Campaign rules with per-build values.

rule MuzzleLoader_campaign_05e750c0cf9b_key_material
{
    meta:
        author = "somesota"
        description = "Build with the string-key base and the contiguous driver GCM tag, nonce and AES-256 key of this build"
        date = "2026-12-02"
        version = "1"
        level = "campaign"
        sample_sha256 = "05e750c0cf9b2d416712ce54b7a8cf20660627de48645f55ad0014d04a267b80"
        confidence = "high"
        reference = "MuzzleLoader report, Detection and hunting, anchors A1 A3"
    strings:
        // A1 data: 32-byte base of the string key derivation
        $base = { 8f 00 fe d3 5d 6b 62 ee 2a 41 05 d1 6f 7b 79 9c 3c f7 0d 43 d7 ae 76 16 65 49 c5 e4 a4 69 7b 7c }
        // A3: GCM tag, nonce and AES-256 key of the embedded driver, contiguous
        $gcm = { e9 01 d5 f8 f1 3b ce c7 1b 4e d8 c0 fd 57 f6 3f 1e 94 55 a5 15 ec 46 08 68 42 65 6e 6f 5b 2e 23 d0 d2 2e 4c e8 1a 72 47 bf 01 01 89 e7 aa df 30 ca d3 d5 d1 4d 3f 8b cc 28 9b b2 7c }
    condition:
        // both per-build blocks must be present
        uint16(0) == 0x5a4d and filesize < 2MB and all of them
}
