// ArxCrypter detection rules. Family confidence: low (a custom x64 crypter stub of unknown
// family; one build seen, so cross-build status of every family anchor is untested).
// Anchors are position-free because a block of generated junk precedes the real code.

rule ArxCrypter_family_stub_code : family
{
    meta:
        author = "somesota"
        description = "x64 crypter stub: modified xxHash32 API hashing, SHA-256-seeded absorb loop of the payload cipher and in-process PE handover"
        date = "2026-11-24"
        version = "1"
        level = "family"
        sample_sha256 = "5541bf99ebfee0f4c9ab33624b49e125348bf02280b9efbb8824919f53c8630c"
        confidence = "medium"
        reference = "ArxCrypter report, Detection and hunting, anchors A2 A7 A8b"
    strings:
        // A2: xxHash32 constants P1+P2 as lea displacement and P2 multiplier in api_hash
        $a2a = { 41 8D 9A 30 44 23 24 }
        $a2b = { 41 69 0C 13 89 35 14 7A }
        // A7: absorb function G byte loop, register-agnostic rotate set 25 21 19 15 13 9 3 1
        $a7 = { C1 C? 19 [3-9] C1 C? 15 [3-9] C1 C? 13 [3-9] C1 C? 0F [3-9] C1 C? 0D [3-9] C1 C? 09 [3-9] C1 C? 03 [3-9] D1 C? }
        // A8b: entry-point handover, DLL flag 0x2000 test then call EP(base,1,0)
        $a8b = { 41 8B 45 28 85 C0 74 ?? 8B C8 B8 00 20 00 00 66 41 85 45 16 48 8D 04 31 74 ?? 45 33 C0 BA 01 00 00 00 48 8B CE FF D0 EB 02 FF D0 }
    condition:
        // PE, bounded size; absorb loop appears twice in the stub, handover once
        uint16(0) == 0x5A4D and filesize < 8MB and #a7 >= 1 and $a8b and 1 of ($a2a, $a2b)
}

rule ArxCrypter_behavior_locale_geofence : behavior geofence
{
    meta:
        author = "somesota"
        description = "Process exit on Russian or Belarusian locale: hashed country and language codes plus LCID compares 0x419 and 0x423"
        date = "2026-11-24"
        version = "1"
        level = "behavior"
        sample_sha256 = "5541bf99ebfee0f4c9ab33624b49e125348bf02280b9efbb8824919f53c8630c"
        confidence = "medium"
        reference = "ArxCrypter report, Reverse guide row 2, Detection and hunting, anchor A5"
    strings:
        // A5: seed-free LCID compares for Russian (0x419) then Belarusian (0x423), jz between
        $lcid = { 81 FB 19 04 00 00 74 ?? 81 FB 23 04 00 00 }
        // A2: API hash constants, locale APIs are resolved by hash
        $a2 = { 41 8D 9A 30 44 23 24 }
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and $lcid and $a2
}

rule ArxCrypter_behavior_inprocess_pe_loader : behavior reflective_loading
{
    meta:
        author = "somesota"
        description = "In-process mapping of a decrypted PE: RtlAddFunctionTable registration then entry-point handover with DLL flag test"
        date = "2026-11-24"
        version = "1"
        level = "behavior"
        sample_sha256 = "5541bf99ebfee0f4c9ab33624b49e125348bf02280b9efbb8824919f53c8630c"
        confidence = "medium"
        reference = "ArxCrypter report, Reverse guide, Detection and hunting, anchors A8a A8b"
    strings:
        // A8a: exception directory size / 12 via 0xAAAAAAAAAAAAAAAB, then call r9 (RtlAddFunctionTable)
        $a8a1 = { 45 8B 85 A0 00 00 00 45 85 C0 74 ?? 48 B8 AB AA AA AA AA AA AA AA 48 F7 E1 48 C1 EA 03 85 D2 74 ?? }
        $a8a2 = { 4A 8D 0C 06 4C 8B C6 41 FF D1 }
        // A8b: entry-point handover
        $a8b = { 41 8B 45 28 85 C0 74 ?? 8B C8 B8 00 20 00 00 66 41 85 45 16 48 8D 04 31 74 ?? 45 33 C0 BA 01 00 00 00 48 8B CE FF D0 EB 02 FF D0 }
    condition:
        uint16(0) == 0x5A4D and filesize < 8MB and all of them
}

// Campaign rules with per-build values.

rule ArxCrypter_campaign_known_keys : campaign
{
    meta:
        author = "somesota"
        description = "Known ArxCrypter builds, per-build values: cipher constants C0 and C1 and the start of the payload key; one or-branch per build"
        date = "2026-11-28"
        version = "1"
        level = "campaign"
        sample_sha256 = "5541bf99ebfee0f4c9ab33624b49e125348bf02280b9efbb8824919f53c8630c"
        confidence = "high"
        reference = "ArxCrypter report, Detection and hunting, anchors A6 and the payload key start"
    strings:
        // Build 5541bf99ebfe. A6: cipher constants C0 then C1, 64 contiguous bytes
        $b5541_c0c1 = { 80 F3 8E 9E 24 0F A2 D6 D0 DE EE 99 D1 48 61 45 E4 BC 92 AE 52 C5 55 AA F7 FF A4 C7 EB DB 30 40 B0 AA 96 CB C1 66 EF 82 45 9F CE C4 FE E6 9B 5F A0 D3 D1 49 E8 68 80 39 DB A7 4F F8 34 CD AB D7 }
        // Build 5541bf99ebfe. Start of the 128-byte payload key
        $b5541_key = { 04 D7 06 74 5C EB 89 26 CB CA 92 53 CD B8 EB 09 }
    condition:
        // PE, bounded size, then one group per build: add further builds as extra "or" branches
        uint16(0) == 0x5A4D and filesize < 8MB and
        (
            ( $b5541_c0c1 and $b5541_key )
        )
}

rule ArxCrypter_campaign_known_builds : campaign
{
    meta:
        author = "somesota"
        description = "Known ArxCrypter builds, API hash seed with its trailing bytes and country-code hash immediates; one or-branch per build"
        date = "2026-11-28"
        version = "3"
        level = "campaign"
        sample_sha256 = "5541bf99ebfee0f4c9ab33624b49e125348bf02280b9efbb8824919f53c8630c"
        confidence = "high"
        reference = "ArxCrypter report, Detection and hunting, anchors A3 A5"
    strings:
        // Build 5541bf99ebfe. A3: API hash seed little-endian followed by 12 unreferenced bytes
        $b5541_seed = { F4 7D F3 EF 24 3D 83 34 5C 0D D1 5C 85 E6 B1 1C }
        // Build 5541bf99ebfe. A5: country-code hash immediates RU BY ru be
        $b5541_h1 = { 3C F8 09 8C }
        $b5541_h2 = { 1E C3 D8 EB }
        $b5541_h3 = { 37 AA 1C 89 }
        $b5541_h4 = { 10 A6 93 E8 }
    condition:
        // PE, bounded size, then one group per build: add further builds as extra "or" branches
        uint16(0) == 0x5A4D and filesize < 8MB and
        (
            ( $b5541_seed and 3 of ($b5541_h*) )
        )
}
