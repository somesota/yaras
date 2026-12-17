// RemusStealer detection rules, published samples f68b10e6f53c, a0889124e151, 650c2b3efe7e and 0e19b2f0197f.
// Family confidence: high for the second build (seven toolkit traits reproduced in its code), medium overall (attribution rests on code similarity with the publicly named Remus stealer).
// Target: native 64-bit PE, no C runtime. API names, strings and C2 URLs are hidden (CRC32 API hashing, per-use string
// decoding, ChaCha20 config), so anchors are code constants, byte patterns and a few plaintext data blocks.

rule RemusStealer_family_crc_hash_obfuscator
{
  meta:
    author = "somesota"
    description = "Remus-like stealer toolkit: seeded CRC32 export hashing, SMBIOS hwid transform, task-field decoder, Chrome app-bound stub decoder"
    date = "2026-12-01"
    version = "4"
    level = "family"
    sample_sha256 = "f68b10e6f53c620cec7cde3d7f31d9be1d0c35d1bf9ccf304908540460642ad7,a0889124e151d08725f6ffe9b84b274cf157cc52ca305f9b66aa228ddb30ba7e,650c2b3efe7e25ff0abf1f02512d59103547bbfb165d4bb5394c68cdd2fb0450,0e19b2f0197f03dbd4943e8ef4c078e95134cf1aac6d9f09f251fe94c86bf6e2"
    confidence = "medium"
    reference = "RemusStealer report, Detection and hunting, anchors A1 A2 A4 A5 A9 A10 A11"
  strings:
    // A1: empty-string CRC 0x69a88187 test followed by the API-hash seed 0x96577e78 load (register prefix wildcarded)
    $a1_seed = { 87 81 A8 69 45 84 ?? 74 ?? [1-2] 78 7E 57 96 }
    // A10: hwid final transform immediates (multiply and add stored as XOR pairs), three build-stable pieces
    $a10_a = { 69 C9 06 85 C3 4D 31 C8 8B 4C 24 ?? 85 C9 74 }
    $a10_b = { 69 C9 B7 FE FA EB 31 C8 8B 4C 24 ?? 85 C9 74 }
    // A11: base64-style task-field decoder (char tests 0x2e, 0x3d, then range folds), stack offsets not involved
    $a11 = { 43 0F B6 3C 19 83 FF 2E 0F 84 ?? ?? ?? ?? 83 FF 3D 0F 84 ?? ?? ?? ?? 8D 5F BF B9 BF FF FF FF 80 FB 1A }
    // A5: XOR-decoder of the 20-byte Chrome ABE pattern (imul 0x49000000, shr 24, xor, 0x15 loop); stack displacements wildcarded
    $a5 = { 45 69 C0 00 00 00 49 41 C1 E8 18 44 32 44 14 ?? 44 88 44 14 ?? 8B 54 24 ?? 83 FA 15 72 }
    // A9: hwid start bytes and the 'RSMB' SMBIOS request header, both in the constant block
    $a9_hwid = { CC E2 65 DB B0 EB 25 8A DC 96 39 FB 24 34 ED 5C }
    $a9_rsmb = { 42 4D 53 52 01 00 00 00 }
    // A10: 42-byte ABE search pattern mask loaded in clear (movabs rax, 0x3eeeeeeff87), identical in the three known builds
    $a10_mask = { 48 B8 87 FF EE EE EE 03 00 00 }
    // A4: config slot selector (movzx, cmp with a per-build byte, xor with a per-build byte, cmp); displacement and the two build bytes wildcarded
    $a4_slot = { 0F B6 05 ?? ?? ?? ?? 40 B6 01 3C ?? 0F 84 ?? ?? ?? ?? 89 C1 80 F1 ?? 3A 0D }
    // A2: first 32 bytes of the 18-dword analyst-tool DLL hash table, identical in the three builds
    $a2_tbl = { 84 1B 10 48 D3 FA F7 E2 C3 C8 3D A2 25 D6 13 74 D6 23 E3 19 69 0F 33 EA 7A 6B BE 35 2B F2 EC F8 }
  condition:
    // MZ header, bounded size; first build: three code anchors or seed plus hwid data;
    // cross-build tier (obfuscator immediates and hwid constants are re-randomised per build): seed code, SMBIOS header and DLL table;
    // layout-independent tier (the compiler may split the seed load, as in the third build): SMBIOS header, DLL table, ABE mask and slot selector all present
    uint16(0) == 0x5A4D and filesize < 2MB and
    (3 of ($a1_seed, $a10_a, $a10_b, $a11, $a5) or ($a1_seed and $a9_hwid and $a9_rsmb) or ($a1_seed and $a9_rsmb and $a2_tbl) or
    ($a9_rsmb and $a2_tbl and $a10_mask and $a4_slot))
}

rule RemusStealer_behavior_locked_file_handle_duplication
{
  meta:
    author = "somesota"
    description = "Copy of locked browser and user files: sharing-violation and lock-conflict status tests, hashed NtDuplicateObject lookup, handle-table walk"
    date = "2026-12-01"
    version = "3"
    level = "behavior"
    sample_sha256 = "f68b10e6f53c620cec7cde3d7f31d9be1d0c35d1bf9ccf304908540460642ad7,650c2b3efe7e25ff0abf1f02512d59103547bbfb165d4bb5394c68cdd2fb0450,0e19b2f0197f03dbd4943e8ef4c078e95134cf1aac6d9f09f251fe94c86bf6e2"
    confidence = "medium"
    reference = "RemusStealer report, Detection and hunting, anchors A12 A13"
  strings:
    // A13: STATUS_SHARING_VIOLATION (0xC0000043) built as XOR pair in the browser reader
    $sv = { B8 8D BC 42 EE 85 C9 75 ?? B9 8D BC 42 EE }
    // A13: STATUS_FILE_LOCK_CONFLICT (0xC0000054) built as XOR pair
    $lc = { B8 29 36 7A 8C 85 C9 75 }
    // A13: STATUS_INFO_LENGTH_MISMATCH (0xC0000004) test that grows the handle-table query buffer
    $ilm = { B9 29 DE 82 B3 85 D2 75 }
    // A13: compare of an export CRC against NtDuplicateObject hash 0x91f0c50f
    $dup = { 81 3C D1 0F C5 F0 91 74 }
    // A12: same two status tests in the third build (other immediates, same instruction shape; file 0xaf2e and 0xaf76)
    $sv3 = { B8 4B D6 64 F5 85 C9 75 ?? B9 4B D6 64 F5 }
    $lc3 = { B8 EF 4F 9C 93 85 C9 75 }
  condition:
    // MZ header, sharing-violation test, lock-conflict test (first build values or third build values) and one of the handle-table pieces
    uint16(0) == 0x5A4D and filesize < 2MB and (($sv and $lc) or ($sv3 and $lc3)) and ($ilm or $dup)
}

rule RemusStealer_behavior_analyst_dll_hash_check
{
  meta:
    author = "somesota"
    description = "Analyst-tool and sandbox DLL check: 18-entry CRC32 table compared against loaded module names, with the API-hash seed code"
    date = "2026-12-01"
    version = "3"
    level = "behavior"
    sample_sha256 = "f68b10e6f53c620cec7cde3d7f31d9be1d0c35d1bf9ccf304908540460642ad7,a0889124e151d08725f6ffe9b84b274cf157cc52ca305f9b66aa228ddb30ba7e,650c2b3efe7e25ff0abf1f02512d59103547bbfb165d4bb5394c68cdd2fb0450,0e19b2f0197f03dbd4943e8ef4c078e95134cf1aac6d9f09f251fe94c86bf6e2"
    confidence = "medium"
    reference = "RemusStealer report, Detection and hunting, anchors A1 A2"
  strings:
    // A2: first 32 bytes of the 18-dword hashed DLL-name table
    $tbl = { 84 1B 10 48 D3 FA F7 E2 C3 C8 3D A2 25 D6 13 74 D6 23 E3 19 69 0F 33 EA 7A 6B BE 35 2B F2 EC F8 }
    // A1: API-hash seed code, as in the family rule
    $a1_seed = { 87 81 A8 69 45 84 ?? 74 ?? [1-2] 78 7E 57 96 }
    // A1: seed 0x96577e78 loaded twice in a row around a test/je (third build layout, file 0x1f522); register prefix fixed to r8d, jump distance wildcarded
    $a1_seed_dbl = { 41 B8 78 7E 57 96 84 C9 74 ?? 41 B8 78 7E 57 96 }
  condition:
    // MZ header, the table and the seed code in either compiler layout
    uint16(0) == 0x5A4D and filesize < 2MB and $tbl and ($a1_seed or $a1_seed_dbl)
}

rule RemusStealer_campaign_known_builds
{
  meta:
    author = "somesota"
    description = "Known RemusStealer builds, one branch per build: integrity marker struct with its CRC32 and the 16-byte hwid start values"
    date = "2026-12-01"
    version = "4"
    level = "campaign"
    sample_sha256 = "f68b10e6f53c620cec7cde3d7f31d9be1d0c35d1bf9ccf304908540460642ad7,a0889124e151d08725f6ffe9b84b274cf157cc52ca305f9b66aa228ddb30ba7e,650c2b3efe7e25ff0abf1f02512d59103547bbfb165d4bb5394c68cdd2fb0450,0e19b2f0197f03dbd4943e8ef4c078e95134cf1aac6d9f09f251fe94c86bf6e2"
    confidence = "high"
    reference = "RemusStealer report, Detection and hunting, anchors A3 A9 and Indicators"
  strings:
    // Build f68b10e6f53c, A3: integrity marker struct (8 bytes) followed by its CRC32 0x04b0b983
    $f68b_marker = { C0 01 03 00 6B 42 A6 BB 83 B9 B0 04 }
    // Build f68b10e6f53c, A9: hwid start values, four little-endian dwords in file order
    $f68b_hwid = { CC E2 65 DB B0 EB 25 8A DC 96 39 FB 24 34 ED 5C }
    // Build a0889124e151, A3: integrity marker struct (8 bytes) followed by its CRC32 0xe79695b3
    $a088_marker = { 90 FD 02 00 6D 49 4B EA B3 95 96 E7 }
    // Build a0889124e151, A9: hwid start values, four little-endian dwords in file order
    $a088_hwid = { 0C 9D DF 1D E9 09 33 FA F9 0F B5 22 0D B4 72 1A }
    // Build 650c2b3efe7e, A3: integrity marker struct (8 bytes, first dword equal to its own file offset 0x320e0) followed by its CRC32 0x0abf6e70
    $c650_marker = { E0 20 03 00 5B 3D 19 08 70 6E BF 0A }
    // Build 650c2b3efe7e, A8: hwid start values, four little-endian dwords in file order
    $c650_hwid = { 62 98 2B 10 0E 4C 96 2A 33 11 4D 15 6C 83 2B 07 }
    // Build 0e19b2f0197f, A3: integrity marker struct (8 bytes, first dword equal to its own file offset 0x320e0, new magic) followed by its CRC32 0x39d7f194
    $e19_marker = { E0 20 03 00 36 DE 61 37 94 F1 D7 39 }
    // Build 0e19b2f0197f, A9: hwid start values, four little-endian dwords in file order (same values as 650c2b3efe7e; the marker tells the builds apart)
    $e19_hwid = { 62 98 2B 10 0E 4C 96 2A 33 11 4D 15 6C 83 2B 07 }
  condition:
    // MZ header, bounded size; one branch per known build, each needing both of its anchors.
    // To add a build: append one "or all of ($newbuild_*)" branch and its strings.
    uint16(0) == 0x5A4D and filesize < 2MB and
    (all of ($f68b_*) or all of ($a088_*) or all of ($c650_*) or all of ($e19_*))
}

// Campaign rules with per-build values.

rule RemusStealer_campaign_known_tags
{
  meta:
    author = "somesota"
    description = "Known RemusStealer campaign tags, one string per known build, plaintext in the build"
    date = "2026-12-01"
    version = "3"
    level = "campaign"
    sample_sha256 = "f68b10e6f53c620cec7cde3d7f31d9be1d0c35d1bf9ccf304908540460642ad7,a0889124e151d08725f6ffe9b84b274cf157cc52ca305f9b66aa228ddb30ba7e,650c2b3efe7e25ff0abf1f02512d59103547bbfb165d4bb5394c68cdd2fb0450,0e19b2f0197f03dbd4943e8ef4c078e95134cf1aac6d9f09f251fe94c86bf6e2"
    confidence = "high"
    reference = "RemusStealer report, Detection and hunting, Indicators"
  strings:
    // Build f68b10e6f53c campaign tag (tag= field and semaphore name suffix)
    $tag_f68b = "91b8bca4002c9ac9274dd008d8155424" ascii fullword
    // Build a0889124e151 campaign tag (tag= field and semaphore name suffix); no fullword: a letter byte sits right before it in the data
    $tag_a088 = "8ea4a1b80153e67a4f872353650dd98f" ascii
    // Build 650c2b3efe7e campaign tag (tag= field and semaphore name suffix); no fullword: a letter byte sits right before it in the data
    $tag_650c = "5a4378fb90db39f09c7b18d1f314e645" ascii
    // Build 0e19b2f0197f campaign tag (tag= field and semaphore name suffix); no fullword: a letter byte may sit right before it in the data
    $tag_0e19 = "1784f7114caba5db2d77950560845248" ascii
  condition:
    // MZ header, bounded size; any known tag (one branch per known campaign)
    uint16(0) == 0x5A4D and filesize < 2MB and any of them
}
