// WardenStealer detection rules (family reference WardenStealer, a Rust stealer and clipper DLL
// whose strings and API names are decoded on demand and whose C2 messages are encrypted envelopes).
// Validated on the two builds published in the report (e06ddbcbf2f1, 624,640 B; 07b0b5b51989, 531,968 B). Byte patterns come from the
// disassembly, with registers, displacements and rip-relative addresses wildcarded. The DLL carries
// no plain import for its behavior (names are decoded at run time), so the anchors are code shapes.

rule WardenStealer_family_cell_codec_dll : family
{
  meta:
    author = "somesota"
    description = "Stealer DLL that decodes strings with the toolkit's keystream decoder and reads them through a dense cell hot path (129 sites in the known build)"
    date = "2026-12-02"
    version = "1"
    level = "family"
    sample_sha256 = "e06ddbcbf2f15776c9e0ba8a2b31e7411ec2903decba31b30a11a4e2813effb3"
    confidence = "medium"
    reference = "WardenStealer report, Detection and hunting, anchors A1 A2 A5"
  strings:
    // A1: keystream init of the string-cell decoder (rol 25, adder and multiplier immediates); the three bytes after the add are register-dependent
    $a1 = { 48 33 CA 48 C1 C1 19 48 B8 0D 15 48 ED 2D D6 10 2F 48 03 C8 ?? ?? ?? 48 BA B9 36 A6 07 58 66 EB 8A 48 0F 45 D1 }
    // A2: keystream mixer loop (rotate 25, shift 24, imul); register numbers wildcarded
    $a2 = { 48 83 E1 07 75 1F 48 C1 C2 19 48 01 C2 4C 8B ?? 49 C1 ?? 18 4C 33 ?? 4D 0F AF ?? }
    // A5: cell hot path, once-flag test then three rip-relative loads; offsets wildcarded
    $a5 = { 8B 05 ?? ?? ?? ?? (85 C0 | 83 F8 ??) 0F 85 ?? ?? ?? ?? 48 8B 15 ?? ?? ?? ?? 4C 8B 05 ?? ?? ?? ?? }
  condition:
    // PE and size bound; decoder core plus a dense cell use, which the injector sharing A1 and A2 does not have (A5 absent there)
    uint16(0) == 0x5A4D and filesize < 2MB and $a1 and $a2 and #a5 > 20
}

rule WardenStealer_family_b64_lz_cell_codec_dll : family
{
  meta:
    author = "somesota"
    description = "Stealer DLL of the second codec generation: string cells decoded with a rotated base64 alphabet (index minus key, 6-bit) and an LZ77 word decoder; the first-generation keystream rule does not match it"
    date = "2026-12-03"
    version = "1"
    level = "family"
    sample_sha256 = "07b0b5b51989e76d79e3163100762b4eea7b389007e4ea8228f3be161dd73377"
    confidence = "medium"
    reference = "WardenStealer report, Detection and hunting, anchors A1 A8 A9"
  strings:
    // A1: the 64-character R1 alphabet in plaintext (shared with the loader's codec, which lacks A8 and A9)
    $alpha = "3c65eElp7/2NztVC+SsRyMUZgHdvXir4IKjwQhJqA8O9kuom1aFT0LxbGPDnfBYW" ascii
    // A8: reverse-table loop, rev[alphabet[i]] = (i - key) AND 0x3f; registers wildcarded
    $rev = { 28 ?? ?? 89 ?? 34 3F ?? 80 ?? 3F ?? 30 ?? ?? 88 }
    // A9: LZ word decode (high byte shift, AND 0x1f, +4 length, shr 5 distance); registers wildcarded
    $lz = { 0F B6 ?? ?? 01 ?? C1 ?? 08 ?? 09 ?? ?? 0F B7 ?? [0-1] 83 ?? 1F ?? 83 ?? 02 ?? 83 ?? FC ?? C1 ?? 05 ?? F7 }
  condition:
    // PE and size bound; alphabet with both decoder loops, so the loader's copy of the alphabet alone does not match
    uint16(0) == 0x5A4D and filesize < 2MB and $alpha and $rev and $lz
}

rule WardenStealer_behavior_app_bound_key_stub : behavior attack_t1055_003
{
  meta:
    author = "somesota"
    description = "Builds the 32-byte stub written into a browser to call CryptUnprotectMemory (App-Bound key theft by thread hijack): immediate stores of 'mov edx,0x20', 'xor r8d,r8d', 'mov rax', 'call rax', 'jmp $', in the base-plus-offset form or the zero-displacement form"
    date = "2026-12-03"
    version = "2"
    level = "behavior"
    sample_sha256 = "e06ddbcbf2f15776c9e0ba8a2b31e7411ec2903decba31b30a11a4e2813effb3,07b0b5b51989e76d79e3163100762b4eea7b389007e4ea8228f3be161dd73377"
    confidence = "high"
    reference = "WardenStealer report, Reverse guide row 7.4, anchor A10, MITRE ATT&CK T1055.003"
  strings:
    // A10: stores from 'BA 20 00 00' (mov edx,0x20) through '45 31' (xor r8d,r8d), '48 B8' (mov rax) and 'FF D0' to 'EB FE' (call rax, jmp $); store registers and displacements wildcarded
    $stub = { 41 C7 [1-2] BA 20 00 00 [4-40] 41 C7 [1-2] 45 31 [4-60] C7 [1-6] 48 B8 [4-60] C7 [1-2] FF D0 [0-12] EB FE }
  condition:
    // PE and size bound; the five stores of one stub builder in order (one hit per build)
    uint16(0) == 0x5A4D and filesize < 2MB and $stub
}

rule WardenStealer_campaign_07b0b5b51989_build_markers : campaign
{
  meta:
    author = "somesota"
    description = "Build 07b0b5b51989: C2 User-Agent, hidden desktop name, the two XOR-encoded C2 hosts and the R1 alphabet"
    date = "2026-12-03"
    version = "1"
    level = "campaign"
    sample_sha256 = "07b0b5b51989e76d79e3163100762b4eea7b389007e4ea8228f3be161dd73377"
    confidence = "high"
    reference = "WardenStealer report, Detection and hunting, anchors A1 A5 A6"
  strings:
    // A5: C2 User-Agent, plaintext (file 0x6d233)
    $ua = "froespooly" ascii
    // hidden desktop name for browser launches, plaintext (file 0x6c150)
    $dt = "blookepteark" ascii
    // A6: host 2 ciphertext, XOR 0x89 (file 0x6c594)
    $h2 = { E2 E8 E0 E8 E7 EE EC E5 FA F0 FA FD EC E4 FA A7 FB EC FA FD }
    // A6: host 1 ciphertext, XOR 0x35 (file 0x7350c)
    $h1 = { 42 5A 46 57 54 56 5E 1B 56 56 }
    // A1: R1 alphabet of this build's string codec
    $alpha = "3c65eElp7/2NztVC+SsRyMUZgHdvXir4IKjwQhJqA8O9kuom1aFT0LxbGPDnfBYW" ascii
  condition:
    // PE and size bound; all five distinct per-build anchors
    uint16(0) == 0x5A4D and filesize < 2MB and all of them
}

rule WardenStealer_campaign_e06ddbcbf2f1_build_markers : campaign
{
  meta:
    author = "somesota"
    description = "Build e06ddbcbf2f1: C2 User-Agent, hidden desktop name, PDB path, R2 layout table with its magics and frame byte table"
    date = "2026-12-02"
    version = "1"
    level = "campaign"
    sample_sha256 = "e06ddbcbf2f15776c9e0ba8a2b31e7411ec2903decba31b30a11a4e2813effb3"
    confidence = "high"
    reference = "WardenStealer report, Detection and hunting, anchors A6 A7 A8 A9"
  strings:
    // C2 User-Agent, plaintext in .rdata
    $ua = "skuormuiass" ascii
    // hidden desktop name used for browser launch, plaintext
    $dt = "eryoukiuwn" ascii
    // PDB path left by the build
    $pdb = "afrirnskukoshos.pdb" ascii
    // A6 with the per-build magics (XOR of the length)
    $a6 = { 01 00 04 02 03 00 00 00 D2 92 A9 B4 01 }
    // A7: frame byte table
    $a7 = { 3B A2 E1 A3 75 94 A6 B3 }
  condition:
    // PE and size bound; all five distinct per-build anchors
    uint16(0) == 0x5A4D and filesize < 2MB and all of them
}

// Campaign rules with per-build values.

rule WardenStealer_campaign_07b0b5b51989_build_uuid : campaign
{
  meta:
    author = "somesota"
    description = "Build 07b0b5b51989: build UUID bytes stamped into every C2 request, the envelope copy-and-XOR code, and the User-Agent"
    date = "2026-12-03"
    version = "1"
    level = "campaign"
    sample_sha256 = "07b0b5b51989e76d79e3163100762b4eea7b389007e4ea8228f3be161dd73377"
    confidence = "high"
    reference = "WardenStealer report, Detection and hunting, anchors A2 A4 A5"
  strings:
    // A4: build UUID, 16 raw bytes (file 0x72f08)
    $uuid = { 01 A0 AC 9E 90 AB 73 74 B3 CE EB DD 71 B5 B0 3A }
    // A2: envelope UUID copy then XOR 0x33 of the body byte; rip-relative loads wildcarded
    $env = { 48 8D 15 ?? ?? ?? ?? 4C 8D 05 ?? ?? ?? ?? 48 89 F9 41 FF D1 44 89 FA 80 F2 33 }
    // A5: C2 User-Agent, plaintext
    $ua = "froespooly" ascii
  condition:
    // PE and size bound; the UUID with at least the envelope code or the User-Agent
    uint16(0) == 0x5A4D and filesize < 2MB and $uuid and ($env or $ua)
}
