// VidarStealer detection rules, first published sample 9b316a492b05.
// Family confidence: medium (family attribution is a hypothesis from code similarity and public Vidar 2 analyses).
// Target: native 64-bit PE. API names and strings are hidden (hash resolution, stack strings, string VM),
// so anchors are code constants and byte patterns, not plaintext.

rule VidarStealer_family_hash_vm_cipher
{
  meta:
    author = "somesota"
    description = "Vidar 2 style stealer: API hash seed and prime plus string-VM keystream ARX constants"
    date = "2026-11-23"
    version = "1"
    level = "family"
    sample_sha256 = "9b316a492b05f8ca06be4dd4158b33305f91b43a4879e61a25cd85f065e47455"
    confidence = "medium"
    reference = "VidarStealer report, Detection and hunting, anchors A1 A3"
  strings:
    // A1: API hash seed 0x63975773 loaded as immediate (registers wildcarded)
    $a1_seed = { 8B C1 44 89 45 ?? 41 B9 73 57 97 63 }
    // A1: API hash prime 0x010003F1 in an imul
    $a1_prime = { 48 03 C8 44 69 CA F1 03 00 01 48 89 4C 24 ?? }
    // A3: keystream constant 0xCD45D37B stored to stack
    $a3_c1 = { C7 04 24 7B D3 45 CD C7 44 24 04 }
    // A3: FNV prime 0x01000193 multiply
    $a3_c2 = { 69 04 24 93 01 00 01 89 04 24 }
    // A3: golden-ratio constant 0x9E3779B9 add
    $a3_c3 = { 05 B9 79 37 9E 89 04 24 }
  condition:
    // MZ header, bounded size, API-hash pair or two of three keystream constants
    uint16(0) == 0x5A4D and filesize < 5MB and
    (all of ($a1_*) or 2 of ($a3_*))
}

rule VidarStealer_behavior_chrome_v20_key_recovery
{
  meta:
    author = "somesota"
    description = "Chrome app-bound key recovery by browser process clone and special user APC: wildcard memmem compare and hashed NtQueueApcThreadEx2 resolution"
    date = "2026-11-23"
    version = "1"
    level = "behavior"
    sample_sha256 = "9b316a492b05f8ca06be4dd4158b33305f91b43a4879e61a25cd85f065e47455"
    confidence = "medium"
    reference = "VidarStealer report, Detection and hunting, anchor A8"
  strings:
    // A8: memmem compare loop with 0xAA wildcard byte
    $memmem = { 0F B6 0C 18 80 F9 AA 74 06 43 38 0C 03 75 }
    // A8: API hash 0x3B4CA0CB (NtQueueApcThreadEx2) passed to the resolver
    $apc = { BA CB A0 4C 3B 48 89 05 ?? ?? ?? ?? 48 8B CB }
  condition:
    // both code anchors; register-dependent bytes are wildcarded or kept as seen
    uint16(0) == 0x5A4D and filesize < 5MB and all of them
}

// Campaign rules with per-build values.

rule VidarStealer_campaign_known_builds : campaign
{
  meta:
    author = "somesota"
    description = "Known VidarStealer builds, per-build values: string key and fallback, S-box heads and encoded v20 needle; one or-branch per build"
    date = "2026-11-28"
    version = "2"
    level = "campaign"
    sample_sha256 = "9b316a492b05f8ca06be4dd4158b33305f91b43a4879e61a25cd85f065e47455"
    confidence = "medium"
    reference = "VidarStealer report, Detection and hunting, anchors A2 A4 A9"
  strings:
    // Build 9b316a492b05. A2: string key then fallback stores
    $b9b31_key = { C7 44 24 0C F3 9D 51 6B EB 08 C7 44 24 0C EF BE AD DE }
    // Build 9b316a492b05. A4: first S-box head (per-build, opcodes rotate)
    $b9b31_sbox1 = { 81 6A AF 91 C8 E3 B6 A1 0D 7D 94 67 2C 0C 62 16 }
    // Build 9b316a492b05. A4: second S-box head
    $b9b31_sbox2 = { 15 4A 4E A3 37 3C 13 BE 3A E6 22 EF 0D 08 83 7B }
    // Build 9b316a492b05. A9: encoded v20 needle, last byte is the XOR key
    $b9b31_needle = { B1 F5 F7 C7 C4 C7 C7 C7 C7 C6 C7 }
  condition:
    // PE, bounded size, then one group per build: add further builds as extra "or" branches
    uint16(0) == 0x5A4D and filesize < 5MB and
    (
      ( all of ($b9b31_*) )
    )
}
