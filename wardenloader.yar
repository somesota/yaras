// WardenLoader detection rules (family reference WardenLoader, a Rust first-stage injector
// hardened by an LLVM obfuscator). Validated on the three published builds (738,816 B, 711,168 B
// and 888,320 B). The builds carry three string codec generations: the first keystream rules
// cover the first build only, the splitmix keystream rule covers the third build, the second
// build has its own campaign rule, and the ntdll scan and the injection behavior cover all
// builds that carry them. Byte patterns come from the disassembly, with registers, displacements
// and the per-build stack offsets wildcarded.

rule WardenLoader_family_string_keystream_decoder : family
{
  meta:
    author = "somesota"
    description = "First-build (7a2073b399c0) codec, absent from 9b5d20de3bc9: shuffled-base64 string and blob decoder of the toolkit: rotate-25 and multiply keystream, skip-57 base64 counter, shuffle seed XOR immediate"
    date = "2026-12-02"
    version = "1"
    level = "family"
    sample_sha256 = "7a2073b399c030f3ddc6fb7978432ceb747fad66466389f176727a27c67fa6b1"
    confidence = "medium"
    reference = "WardenLoader report, Detection and hunting, anchors A1a A1b A1c A2b A3a"
  strings:
    // A1a: keystream key derivation, XOR immediate, rol 25, adder and zero-key state; gaps wildcarded
    $a1a = { 48 BA 32 45 E9 B6 04 46 06 A6 [0-3] 48 33 CA 48 C1 C1 19 48 B8 0D 15 48 ED 2D D6 10 2F 48 03 C8 [3] 48 BA B9 36 A6 07 58 66 EB 8A 48 0F 45 D1 }
    // A1b: keystream step (rol 25, add, shift 24, imul, shift 32); register numbers wildcarded
    $a1b = { 48 C1 C2 19 48 01 C2 4? 8B ?? 49 C1 E? 18 4? 33 ?? 4D 0F AF ?? 4D ?? ?? 49 C1 E? 20 4D 31 ?? }
    // A1c: the four keystream immediates (key XOR, adder, zero-key state, multiplier) in any code layout
    $a1c = { 32 45 E9 B6 04 46 06 A6 [0-60] 0D 15 48 ED 2D D6 10 2F [0-60] B9 36 A6 07 58 66 EB 8A [0-60] B5 B4 BC 4E C8 84 CA DC }
    // A3a: base64 decoder counter that skips every 57th character
    $a3a = { 49 FF C? BA 00 00 00 00 49 83 FE 38 74 ?? 49 FF C6 41 0F B6 5? FF }
    // A2b: splitmix64 seed XOR immediate of the alphabet shuffle
    $a2b = { DB 28 B4 A0 D1 7E 03 E7 }
  condition:
    // PE header and size bound; the keystream core (A1a or A1c) plus the step and one decoder detail, so a single common immediate cannot fire
    uint16(0) == 0x5A4D and filesize < 2MB and ($a1a or $a1c) and $a1b and ($a3a or $a2b)
}

rule WardenLoader_family_alphabet_seed_constants : family
{
  meta:
    author = "somesota"
    description = "First-build (7a2073b399c0) codec, absent from 9b5d20de3bc9: keystream and shuffle immediates of the toolkit's string and payload decoder found together as 64-bit constants"
    date = "2026-12-02"
    version = "1"
    level = "family"
    sample_sha256 = "7a2073b399c030f3ddc6fb7978432ceb747fad66466389f176727a27c67fa6b1"
    confidence = "medium"
    reference = "WardenLoader report, Recipe R1 steps table, anchor A1c"
  strings:
    // keystream key XOR 0xa6064604b6e94532, little-endian
    $k1 = { 32 45 E9 B6 04 46 06 A6 }
    // keystream adder 0x2f10d62ded48150d
    $k2 = { 0D 15 48 ED 2D D6 10 2F }
    // keystream multiplier 0xdcca84c84ebcb4b5
    $k3 = { B5 B4 BC 4E C8 84 CA DC }
    // shuffle seed XOR 0xe7037ed1a0b428db
    $k4 = { DB 28 B4 A0 D1 7E 03 E7 }
  condition:
    // all four constants, order and layout free, so a recompiled variant still matches
    uint16(0) == 0x5A4D and filesize < 2MB and all of them
}

rule WardenLoader_campaign_7a2073b399c0_brand_r3_image_transform : campaign
{
  meta:
    author = "somesota"
    description = "Build 7a2073b399c0: random-word brand in the debug path, version information and manifest, decoy path words, and the remote image transform immediates"
    date = "2026-12-02"
    version = "1"
    level = "campaign"
    sample_sha256 = "7a2073b399c030f3ddc6fb7978432ceb747fad66466389f176727a27c67fa6b1"
    confidence = "high"
    reference = "WardenLoader report, Detection and hunting, anchors A6 A8a A8b; Indicators table host artifacts"
  strings:
    // A6: generator brand in the PDB path and manifest identity (ASCII)
    $brand_a = "afrirnskukoshos" ascii
    // A6: same brand in the version information (UTF-16)
    $brand_w = "afrirnskukoshos" wide
    // decoy and injection-attempt path words of the build
    $p1 = "minxes" ascii
    $p2 = "alcoves" ascii
    $p3 = "deducible" ascii
    // A8a: R3 block fill, three movabs immediates; stack and register bytes kept exact, no wildcard needed
    $r3 = { 48 B8 97 18 30 49 EE 24 A8 E8 49 89 40 30 48 B8 41 C4 74 23 77 76 84 3D 49 89 40 10 48 B8 03 56 7E 7D 51 AC BB B2 }
    // A8b: register-tolerant form of the same fill, for a recompiled build with other registers
    $r3b = { 4? B? 97 18 30 49 EE 24 A8 E8 [4-12] 4? B? 41 C4 74 23 77 76 84 3D [4-12] 4? B? 03 56 7E 7D 51 AC BB B2 }
  condition:
    // PE header, size bound; brand in both encodings, the R3 fill (either form) and at least 2 of the 3 path words, so no single string decides
    uint16(0) == 0x5A4D and filesize < 2MB and $brand_a and $brand_w and ($r3 or $r3b) and 2 of ($p*)
}

rule WardenLoader_behavior_remote_rwx_injection_chain : behavior injection
{
  meta:
    author = "somesota"
    description = "Open a process, allocate RWX memory in it and start a remote thread, from a Rust loader whose API names are encrypted; three compiled variants of each step"
    date = "2026-12-05"
    version = "3"
    level = "behavior"
    sample_sha256 = "7a2073b399c030f3ddc6fb7978432ceb747fad66466389f176727a27c67fa6b1,9b5d20de3bc902c481465ec98d4ffd5c6656ea395a47858b31a320fb2675e754,c1aaadf47d36cd5f30a9502e5b8b4ed400bec2abfe2f57dc3927801c62aae002"
    confidence = "medium"
    reference = "WardenLoader report, Reverse guide rows 6 8.2 9, anchors A5a A5b A5c; third build report, Detection and hunting, anchor A5"
  strings:
    // A5a, first build: VirtualAllocEx with PAGE_EXECUTE_READWRITE (0x40) and MEM_COMMIT|RESERVE (0x3000); stack displacements wildcarded
    $alloc1 = { C7 44 24 20 40 00 00 00 48 8B 8C 24 ?? ?? ?? ?? 31 D2 49 89 F0 41 B9 00 30 00 00 FF 94 24 }
    // A5 VirtualAllocEx, second build: same arguments, other registers and a call through a register
    $alloc2 = { C7 44 24 20 40 00 00 00 4C 89 ?? 31 D2 4C 8B 44 24 ?? 41 B9 00 30 00 00 41 FF D? }
    // A5b, first build: CreateRemoteThread with NULL parameter; the start offset immediate depends on the payload size
    $thread1 = { 49 81 C1 ?? ?? ?? ?? 31 C0 48 89 44 24 30 48 89 44 24 20 C7 44 24 28 00 00 00 00 48 8B 8C 24 ?? ?? ?? ?? 31 D2 45 31 C0 FF 94 24 }
    // A5 CreateRemoteThread, second build: three zeroed stack arguments then a call through the stack slot
    $thread2 = { 48 83 64 24 30 00 83 64 24 28 00 48 83 64 24 20 00 48 8B 4C 24 ?? 31 D2 45 31 C0 FF 94 24 ?? ?? ?? ?? }
    // A5c, first build: OpenProcess with access mask 0x478 (no create-thread right)
    $open1 = { B9 78 04 00 00 41 89 F0 31 D2 FF D7 48 89 84 24 }
    // A5 OpenProcess, second build: access mask 0x1fffff (PROCESS_ALL_ACCESS)
    $open2 = { B9 FF FF 1F 00 31 D2 45 89 ?? 41 FF D? }
    // A5 VirtualAllocEx, third build: RWX argument, then a register move to r8 before the zeroed address; stack displacement wildcarded
    $alloc3 = { C7 44 24 20 40 00 00 00 48 8B 8C 24 ?? ?? ?? ?? 4C 8B C6 31 D2 41 B9 00 30 00 00 FF 94 24 }
    // A5 CreateRemoteThread, third build: start offset (payload size dependent) and registers wildcarded, three zeroed arguments, call through a stack slot
    $thread3 = { 49 81 C? ?? ?? ?? ?? 31 C0 48 89 44 24 30 48 89 44 24 20 C7 44 24 28 00 00 00 00 31 D2 4D 89 ?? 48 89 ?? 45 31 C0 FF 94 24 }
    // A5 OpenProcess, third build: access mask 0x478 (no create-thread right) loaded after the pid move, call through a register
    $open3 = { 31 D2 44 8B ?? B9 78 04 00 00 FF D? }
  condition:
    // PE header, size bound; all three steps of the chain, in the form of one build (a variant of each step), each with at least 10 fixed bytes
    uint16(0) == 0x5A4D and filesize < 2MB and ($alloc1 or $alloc2 or $alloc3) and ($thread1 or $thread2 or $thread3) and ($open1 or $open2 or $open3)
}

rule WardenLoader_family_ntdll_stub_scan : family
{
  meta:
    author = "somesota"
    description = "Scan of ntdll for the 9-byte-prefixed stub marker: read a word and a byte at +2 into a 24-bit value, shift 16, compare with the immediate that spells the instruction mov r8d, 9"
    date = "2026-12-02"
    version = "1"
    level = "family"
    sample_sha256 = "7a2073b399c030f3ddc6fb7978432ceb747fad66466389f176727a27c67fa6b1,9b5d20de3bc902c481465ec98d4ffd5c6656ea395a47858b31a320fb2675e754"
    confidence = "medium"
    reference = "WardenLoader report, Detection and hunting, anchor A4"
  strings:
    // A4: 16-bit load, byte load at +2, shl 16, or, then cmp with 0x9b841; registers wildcarded, the prefix byte of the 32-bit forms optional
    $scan = { 0F B7 ?? [0-1] 4? 0F B6 ?? 02 [0-1] C1 E? 10 [0-1] (09|0B) ?? [0-1] 81 F? 41 B8 09 00 }
  condition:
    // PE header and size bound; one distinctive compare sequence common to both builds (about 14 fixed bytes)
    uint16(0) == 0x5A4D and filesize < 2MB and $scan
}

rule WardenLoader_campaign_9b5d20de3bc9_brand_decoder : campaign
{
  meta:
    author = "somesota"
    description = "Build 9b5d20de3bc9: random-word brand in the debug path and version information, plaintext alphabet of its string codec, resolver cache multiplier and codec decoder bytes"
    date = "2026-12-02"
    version = "1"
    level = "campaign"
    sample_sha256 = "9b5d20de3bc902c481465ec98d4ffd5c6656ea395a47858b31a320fb2675e754"
    confidence = "high"
    reference = "WardenLoader report, Detection and hunting, anchors A1 A2 A3 A6; Indicators table"
  strings:
    // A6: brand in the PDB path (ASCII)
    $brand_a = "feanyiaots" ascii
    // A6: brand in RT_VERSION InternalName and OriginalFilename (UTF-16)
    $brand_w = "Feanyiaots" wide
    // A6: CompanyName word in RT_VERSION (UTF-16)
    $company = "oiactoentz" wide
    // A2: plaintext alphabet of the build's codec
    $alpha = "3c65eElp7/2NztVC+SsRyMUZgHdvXir4IKjwQhJqA8O9kuom1aFT0LxbGPDnfBYW" ascii
    // A3: resolver cache key multiply by 0x3a858063; the following call displacement wildcarded in the last byte only
    $mul = { 69 F9 63 80 85 3A 44 01 C7 E8 }
    // A1: reverse-table build loop of the codec decoder
    $rev = { 44 00 E2 80 E2 3F 88 54 04 ?? 49 FF C4 }
    // A1: LZ match-word load
    $lz = { 42 0F B6 34 29 42 0F B6 44 29 01 }
    // decoy path words of the build, in the string pool
    $p1 = "syphilitic" ascii
    $p2 = "tufted" ascii
    $p3 = "gouge" ascii
  condition:
    // PE header, size bound; brand (ASCII and UTF-16), the alphabet, and at least two of the codec byte anchors or path words, so no single string decides
    uint16(0) == 0x5A4D and filesize < 2MB and $brand_a and $brand_w and $alpha and 2 of ($mul, $rev, $lz, $company, $p*)
}

rule WardenLoader_family_splitmix_keystream_decoder : family
{
  meta:
    author = "somesota"
    description = "Third-build (c1aaadf47d36) codec generation: splitmix-style keystream immediates (adder and two multipliers) of the shuffled-base64 string and blob decoder, repeated at several decoder sites, absent from the first two builds"
    date = "2026-12-05"
    version = "1"
    level = "family"
    sample_sha256 = "c1aaadf47d36cd5f30a9502e5b8b4ed400bec2abfe2f57dc3927801c62aae002"
    confidence = "medium"
    reference = "WardenLoader report, Detection and hunting, anchor A2; Indicators table codec constants"
  strings:
    // A2: keystream adder 0x8a622c6cf9e5efdf, 64-bit immediate load, REX byte and register wildcarded
    $k1 = { 4? B? DF EF E5 F9 6C 2C 62 8A }
    // A2: first keystream multiplier 0x5425ad8391e4edc1, same wildcards
    $k2 = { 4? B? C1 ED E4 91 83 AD 25 54 }
    // A2: second keystream multiplier 0x1599504ed8d9f4d1, same wildcards
    $k3 = { 4? B? D1 F4 D9 D8 4E 50 99 15 }
    // A1: alphabet shuffle XOR 0xe7037ed1a0b428db, shared with the first build
    $shuf = { DB 28 B4 A0 D1 7E 03 E7 }
  condition:
    // PE header and size bound; the three keystream immediates, each at least twice (stub, string, body and header decoders each load them), plus the shuffle XOR, so no single common immediate fires
    uint16(0) == 0x5A4D and filesize < 2MB and #k1 >= 2 and #k2 >= 2 and #k3 >= 2 and $shuf
}

rule WardenLoader_campaign_c1aaadf47d36_brand_r3_alphabet_builder : campaign
{
  meta:
    author = "somesota"
    description = "Build c1aaadf47d36: random-word brand in the debug path and version information, the image transform constants of the loader and the alphabet builder bytes"
    date = "2026-12-05"
    version = "1"
    level = "campaign"
    sample_sha256 = "c1aaadf47d36cd5f30a9502e5b8b4ed400bec2abfe2f57dc3927801c62aae002"
    confidence = "high"
    reference = "WardenLoader report, Detection and hunting, anchors A3 A7; Indicators table host artifacts and codec constants"
  strings:
    // A7: brand in the PDB path (ASCII)
    $brand_a = "frequarara" ascii
    // A7: brand and invented vendor in the version information (UTF-16)
    $brand_w = "Frequarara" wide
    $vendor_w = "Vamerk Technologies" wide
    // image transform constants of the loader: seed mix multiplier, per-byte LCG increment and multiplier, little-endian
    $r3a = { 9D 25 ED 6D A6 C1 50 7C }
    $r3b = { ED 52 0D EB 9F E2 16 9C }
    $r3c = { 59 82 AD 66 A2 0D 9B A0 }
    // A3: alphabet builder, store of 'z' and loop setup (first 16 bytes), registers kept exact
    $abuild = { C6 01 7A 8A 09 41 B8 0C 00 00 00 42 88 4C 04 38 }
  condition:
    // PE header, size bound; brand in both encodings, the vendor, all three loader constants and the builder, so the payload that shares the brand does not match
    uint16(0) == 0x5A4D and filesize < 2MB and $brand_a and $brand_w and $vendor_w and all of ($r3*) and $abuild
}
