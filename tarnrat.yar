// TarnRat rules. Toolkit of an HVNC WebSocket agent (members 69918d9d119a agent, fd08fd154a86 helper DLL).
// Byte patterns come from the disassembly, displacements and rip-relative operands wildcarded.

rule TarnRat_family_abe_helper_exports : family
{
    meta:
        author = "somesota"
        description = "TarnRat browser-key helper DLL, standalone or embedded in the agent image: toolkit export name strings and browser process-name selection block"
        date = "2026-12-05"
        version = "1"
        level = "family"
        sample_sha256 = "69918d9d119a38d388e7c8fc6fb5d259cb67dc0c3731b59827632c3864a7d760,fd08fd154a8690edf60f3e8eeac6e0a3121fd1021ab65fd3437b07e6b8590572"
        confidence = "medium"
        reference = "TarnRat report, Detection and hunting, anchors A3 A10 A11 of the helper"
    strings:
        // export directory names: DLL name, thread routine and mailbox symbol, NUL separated (helper anchor A11, strongest single anchor)
        $exp = { 68 76 6E 63 5F 61 62 65 2E 64 6C 6C 00 61 62 65 5F 62 6F 6F 74 73 74 72 61 70 00 67 5F 61 62 65 5F 73 63 72 61 74 63 68 00 }
        // browser process-name selection block in table order (helper anchor A10), single names are generic, the order is the toolkit's
        $proc = { 63 68 72 6F 6D 65 2E 65 78 65 00 62 72 61 76 65 2E 65 78 65 00 6D 73 65 64 67 65 2E 65 78 65 00 61 76 61 73 74 62 72 6F 77 73 65 72 2E 65 78 65 00 }
    condition:
        // PE of the small helper size class or of the agent size class that carries it; both blocks required
        uint16(0) == 0x5A4D and filesize < 4MB and $exp and $proc
}

rule TarnRat_family_string_decoder : family
{
    meta:
        author = "somesota"
        description = "TarnRat agent: inline per-string xorshift64 decoders, golden-ratio seed mix followed by the 13, 7, 17 shift sequence, repeated at many sites"
        date = "2026-12-05"
        version = "1"
        level = "family"
        sample_sha256 = "69918d9d119a38d388e7c8fc6fb5d259cb67dc0c3731b59827632c3864a7d760"
        confidence = "medium"
        reference = "TarnRat report, Recipe R1 string records, Detection and hunting anchor A1"
    strings:
        // 64-bit seed mixer loaded by movabs into rax, rdx or rcx (132 sites in the build), the constant alone is generic
        $mix = { 48 B? 15 7C 4A 7F B9 79 37 9E }
        // shift 13, 7, 17 xorshift step with the xor and move between shifts, registers wildcarded
        $xs = { 48 C1 ?? 0D 48 31 ?? 48 89 ?? 48 C1 ?? 07 48 31 ?? 48 89 ?? 48 C1 ?? 11 48 31 }
    condition:
        // PE of agent size class; the mixer is inlined many times, so a threshold on the count removes stray hits, and the shift step must be present
        uint16(0) == 0x5A4D and filesize > 500KB and filesize < 8MB and #mix > 20 and #xs > 20
}

rule TarnRat_family_appended_stub : family
{
    meta:
        author = "somesota"
        description = "TarnRat agent: appended post-link stub with the PGD1 header and the djb2 API resolver (hash immediates for VirtualProtect and FlushInstructionCache)"
        date = "2026-12-05"
        version = "1"
        level = "family"
        sample_sha256 = "69918d9d119a38d388e7c8fc6fb5d259cb67dc0c3731b59827632c3864a7d760"
        confidence = "medium"
        reference = "TarnRat report, Recipe R3 stub API hashing, Detection and hunting anchor A2"
    strings:
        // stub entry: once flag test, register save sequence, frame allocation (A2, file 0x1D7475)
        $entry = { 80 3D ?? ?? ?? ?? 00 0F 84 01 00 00 00 C3 C6 05 ?? ?? ?? ?? 01 53 55 41 54 41 55 41 56 41 57 51 52 41 50 41 51 56 57 48 81 EC 28 01 00 00 }
        // djb2 loop: seed 0x1505, lowercase or 0x20, multiply by 33 (A2, file 0x1D771B), the jump offset wildcarded
        $djb2 = { 49 C7 C0 05 15 00 00 48 0F B6 06 84 C0 0F 84 ?? ?? ?? ?? 48 FF C6 83 C8 20 45 6B C0 21 41 01 C0 }
        // header magic of the stub
        $magic = "PGD1" ascii
    condition:
        // PE of agent size class, the resolver prologue and the loop, with the header magic
        uint16(0) == 0x5A4D and filesize > 500KB and filesize < 8MB and $entry and $djb2 and $magic
}

rule TarnRat_behavior_etw_amsi_patch : behavior
{
    meta:
        author = "somesota"
        description = "TarnRat agent: in-memory patch builders for EtwEventWrite (single return) and AmsiScanBuffer (error return stub), patch bytes never stored contiguously"
        date = "2026-12-05"
        version = "1"
        level = "behavior"
        sample_sha256 = "69918d9d119a38d388e7c8fc6fb5d259cb67dc0c3731b59827632c3864a7d760"
        confidence = "medium"
        reference = "TarnRat report, Reverse guide row 2, Detection and hunting anchor A4, MITRE ATT&CK T1685"
    strings:
        // AMSI patch builder: mov eax,0x80070057 assembled on the stack then a 6-byte write length (A4, file 0x2390C)
        $amsi = { B8 80 C3 FF FF 48 8D 54 24 ?? 41 B8 06 00 00 00 C7 44 24 ?? B8 57 00 07 66 89 44 24 ?? }
        // ETW patch builder: single ret byte, 3-byte write length (A4, file 0x7A45C)
        $etw = { B8 32 C0 FF FF 48 8D 54 24 ?? 41 B8 03 00 00 00 C6 44 24 ?? C3 }
    condition:
        // PE of agent size class, both builders (each is short, together they are the pair of defence patches)
        uint16(0) == 0x5A4D and filesize > 500KB and filesize < 8MB and $amsi and $etw
}

rule TarnRat_behavior_app_bound_key_helper : behavior
{
    meta:
        author = "somesota"
        description = "App-Bound key recovery helper of the TarnRat toolkit: mailbox length gate, elevation-service call dispatch, 32-byte key check and copy, with the browser table"
        date = "2026-12-05"
        version = "1"
        level = "behavior"
        sample_sha256 = "69918d9d119a38d388e7c8fc6fb5d259cb67dc0c3731b59827632c3864a7d760,fd08fd154a8690edf60f3e8eeac6e0a3121fd1021ab65fd3437b07e6b8590572"
        confidence = "medium"
        reference = "TarnRat report, Detection and hunting, helper anchors A1 A2 A4 A5 A7 A10, MITRE ATT&CK T1555.003"
    strings:
        // thread routine prologue to the CoInitializeEx call, displacements wildcarded (A1, file 0x1870)
        $a1 = { 41 56 41 55 41 54 55 57 56 53 48 83 EC 60 48 8D 05 ?? ?? ?? ?? BA 02 00 00 00 48 85 C9 48 89 CB 48 0F 44 D8 31 C9 FF 15 ?? ?? ?? ?? }
        // mailbox blob length gate (length-1 <= 0x1FFF) then BSTR allocation from the blob (A2, file 0x18AF and 0x18F0)
        $a2 = { 8B 53 10 8D 42 FF 3D FF 1F 00 00 76 }
        $a2b = { 48 8D 4B 38 FF 15 ?? ?? ?? ?? }
        // key length check against 32 and byte copy into the mailbox key field (A5, file 0x1A86)
        $a5 = { FF 15 ?? ?? ?? ?? 83 F8 20 0F 85 ?? ?? ?? ?? 48 8B 7C 24 58 31 C9 0F 1F 40 00 0F B6 04 0F 88 44 0B 18 48 83 C1 01 48 83 F9 20 75 EE }
        // Chrome table entry body: slot 5 with the vendor elevation-service identifiers (A7, file 0x40E8)
        $chrome = { 05 00 00 00 E0 60 88 70 41 F6 11 46 88 95 7D 86 7D D3 67 5B CF BE 3A 46 0D 41 7F 40 8A F5 0D F3 5A 00 5C C8 01 00 00 00 8B 20 F5 1B }
    condition:
        // PE of helper size class or of the agent that embeds it; the key copy and length gate with the prologue, and the browser table, so a bare vendor identifier does not fire
        uint16(0) == 0x5A4D and filesize < 4MB and $a1 and $a5 and $a2 and $a2b and $chrome
}

rule TarnRat_campaign_69918d9d119a_build_tag : campaign
{
    meta:
        author = "somesota"
        description = "TarnRat agent build 69918d9d119a: build tag in the plain string table and in the UTF-16 version information, with the appended stub header and the browser-helper export names"
        date = "2026-12-05"
        version = "1"
        level = "campaign"
        sample_sha256 = "69918d9d119a38d388e7c8fc6fb5d259cb67dc0c3731b59827632c3864a7d760"
        confidence = "high"
        reference = "TarnRat report, Indicators of compromise (build tag row), Recipe R1 decoded values"
    strings:
        // build tag "MsRun-3829", ASCII once (file 0x1D5833)
        $tag_a = "MsRun-3829" ascii
        // build tag in UTF-16 version info and manifest, several occurrences (file 0x1D5EBC and following)
        $tag_w = "MsRun-3829" wide
        // appended stub header magic (file 0x1D7838)
        $magic = "PGD1" ascii
        // toolkit export names of the embedded helper
        $exp = { 68 76 6E 63 5F 61 62 65 2E 64 6C 6C 00 61 62 65 5F 62 6F 6F 74 73 74 72 61 70 00 }
    condition:
        // PE of agent size class, the tag in both encodings (wide at least three times), the stub header and the helper names
        uint16(0) == 0x5A4D and filesize > 500KB and filesize < 8MB and $tag_a and #tag_w >= 3 and $magic and $exp
}

// Campaign rules with per-build values.

rule TarnRat_campaign_69918d9d119a_operator_keys : campaign
{
    meta:
        author = "somesota"
        description = "TarnRat agent build 69918d9d119a: operator Ed25519 signing key and appended stub RC4 key, raw bytes in the image"
        date = "2026-12-05"
        version = "1"
        level = "campaign"
        sample_sha256 = "69918d9d119a38d388e7c8fc6fb5d259cb67dc0c3731b59827632c3864a7d760"
        confidence = "high"
        reference = "TarnRat report, Detection and hunting, anchor A7, Recipe R3 and R4"
    strings:
        // operator Ed25519 public key that gates updates and signed loads, 32 raw bytes (file 0x1ADEE0)
        $ed = { 7C 24 21 00 D6 72 37 D2 9D E7 51 30 60 44 16 6F 83 A0 AD 1E DE B9 24 05 94 3E DB AB 34 84 D7 C0 }
        // stub RC4 key, 16 raw bytes after the PGD1 header (file 0x1D7840)
        $rc4 = { B2 16 7E 65 87 9F CE 6C F7 96 94 D2 F2 1E 2F 43 }
        $magic = "PGD1" ascii
    condition:
        // PE of agent size class; the signing key with the stub header and its key
        uint16(0) == 0x5A4D and filesize > 500KB and filesize < 8MB and $ed and $rc4 and $magic
}
