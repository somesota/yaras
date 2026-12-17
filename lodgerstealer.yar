// LodgerStealer toolkit: Rust browser injector (2d751d82) and Rust stealer DLL (e4d57f8b).
// Anchors come from the analysis reports, sections "Detection and hunting" and "Appendix: YARA anchors".

rule LodgerStealer_family_syscall_toolkit
{
    meta:
        author = "somesota"
        description = "Toolkit code shared by the LodgerStealer injector and stealer DLL: hand-written indirect-syscall invoker, cryptify default-key load and syscall string block"
        date = "2026-12-04"
        version = "1"
        level = "family"
        sample_sha256 = "2d751d8262710815a495fe28ed8eb221cd050228fd1e4ad0e9031c43015b0e7c,e4d57f8b22ff4cee73fa6fc773dde66ab43cdce1fa44017d9fa44089d3479416"
        confidence = "high"
        reference = "LodgerStealer report, Detection and hunting, anchors A1 A2 A3 (stealer) and Appendix: YARA anchors"
    strings:
        // A1: 71-byte hand-written indirect-syscall invoker; stack-frame size and arg-count immediates wildcarded to survive recompiles
        $invoker = { 55 48 8B EC 53 57 56 48 81 EC ?? ?? ?? ?? 48 8B D9 4C 8B D2 49 8B D0 4D 8B C1 4C 8B 4D 30 48 8D 75 38 48 8D 7C 24 20 48 C7 C1 ?? 00 00 00 F3 48 A5 0F B7 43 0C 4C 8B 1B 41 FF D3 }
        // A2: load of the public cryptify default key by two immediates; registers and stack offset wildcarded
        $key_load = { 48 B? 78 6E 61 73 66 66 33 77 4? 89 ?? C7 4? 08 63 65 64 6A }
        // A3: first 32 bytes of the cryptify ciphertext block (ntdll.dll and the syscall error text); same bytes in both stages
        $block = { 16 1A 05 1F 0A 48 57 1B 0F 65 3E 0F 08 1F 03 02 13 03 0C 45 02 03 16 0A 41 01 03 17 46 1E 11 00 }
    condition:
        // PE of reasonable size; the key load alone matches any cryptify build, so all three toolkit anchors are required
        uint16(0) == 0x5A4D and filesize < 8MB and all of them
}

rule LodgerStealer_behavior_edge_startup_boost_syscall_injector
{
    meta:
        author = "somesota"
        description = "Injector stage: disables Edge Startup Boost through policy values, resolves syscalls by sorted Zw exports with a 0F 05 C3 gadget scan, starts a hidden browser and injects"
        date = "2026-12-04"
        version = "1"
        level = "behavior"
        sample_sha256 = "2d751d8262710815a495fe28ed8eb221cd050228fd1e4ad0e9031c43015b0e7c"
        confidence = "high"
        reference = "LodgerStealer report, Detection and hunting, anchors A3 A4 A5 (injector) and Appendix: YARA anchors"
    strings:
        // A5: Edge policy key and value names, plain ASCII, NUL-terminated but glued to the previous literal (no fullword), not cryptified
        $policy = "SOFTWARE\\Policies\\Microsoft\\Edge" ascii
        $boost = "StartupBoostEnabled" ascii fullword
        // A5: browser table entry for a secondary browser launched by the injector
        $comet = "\\Perplexity\\Comet\\Application\\comet.exe" ascii
        // A4: gadget scan shape, cmp byte [r+1],5 / cmp byte [r+2],0xC3 for the 0F 05 C3 syscall gadget; registers wildcarded
        $gadget = { 80 7? 01 05 75 ?? 80 7? 02 C3 75 }
        // A3: cryptify default-key immediates, combined because alone they match any default-key build
        $key = { 48 B8 78 6E 61 73 66 66 33 77 48 89 03 C7 43 08 63 65 64 6A }
    condition:
        // policy values and the gadget scan are the behavior; the browser entry and key tie it to this injector
        uint16(0) == 0x5A4D and filesize < 8MB and $policy and $boost and $gadget and $key and $comet
}

rule LodgerStealer_behavior_reflective_loader_self_map
{
    meta:
        author = "somesota"
        description = "Stealer DLL export loader: PEB walk with ROR13 module and export hashing, rdtsc-seeded LCG header wipe, self-mapping reflective load"
        date = "2026-12-04"
        version = "1"
        level = "behavior"
        sample_sha256 = "e4d57f8b22ff4cee73fa6fc773dde66ab43cdce1fa44017d9fa44089d3479416"
        confidence = "high"
        reference = "LodgerStealer report, Detection and hunting, anchor A6 and Appendix: YARA anchors"
    strings:
        // A6: rdtsc header-wipe LCG sequence, MMIX constants; the sequence is the anchor, not the constants
        $lcg = { 0F 31 48 C1 E2 20 48 0B C2 4C 8B C0 45 39 75 54 76 ?? 45 8B 55 54 4C 8B CF 48 B8 2D 7F 95 4C 2D F4 51 58 4C 0F AF C0 48 B8 4F 81 67 F7 7E 7B 05 14 4C 03 C0 49 8B C0 48 C1 E8 21 }
        // A6: ROR13 module-name hash loop ending on the kernel32 and ntdll hash compares
        $mod = { 41 C1 CA 0D 44 03 D1 80 E9 61 41 8B C2 41 83 C2 E0 80 F9 19 44 0F 47 D0 49 FF C3 B8 FF FF 00 00 66 03 F8 75 ?? 41 81 FA 5B BC 4A 6A 75 ?? 4C 8B 42 20 EB ?? 41 81 FA 5D 68 FA 3C }
        // A6: ROR13 export-name hash loop ending on the LoadLibraryA hash compare
        $exp = { C1 C9 0D 0F BE C0 03 C8 41 8A 02 84 C0 75 ?? 81 F9 8E 4E 0E EC }
    condition:
        // DLL-sized PE; all three sequences together, since the hash loops alone are public ReflectiveLoader code
        uint16(0) == 0x5A4D and filesize < 8MB and all of them
}

rule LodgerStealer_behavior_app_bound_key_com_elevation
{
    meta:
        author = "somesota"
        description = "Stealer DLL: Chromium App-Bound Encryption key recovery through the browser elevation-service COM interface (Chrome, Edge and Brave CLSID and IID immediates)"
        date = "2026-12-04"
        version = "1"
        level = "behavior"
        sample_sha256 = "e4d57f8b22ff4cee73fa6fc773dde66ab43cdce1fa44017d9fa44089d3479416"
        confidence = "high"
        reference = "LodgerStealer report, Detection and hunting, anchors A5 A8 and Appendix: YARA anchors"
    strings:
        // A5: Local State field holding the app-bound key, plain ASCII
        $field = "\"app_bound_encrypted_key\":\"" ascii
        // A8: elevation-service CLSID immediate stores; registers wildcarded, vendor values are public
        $chrome = { 48 B? 88 95 7D 86 7D D3 67 5B ?? E0 60 88 70 66 ?? 41 F6 66 ?? ?? 11 46 }
        $edge = { 48 B8 91 40 28 97 C7 C6 97 67 B9 6C E9 CB 1F 66 BA 97 16 66 41 B8 AF 43 }
        $brave = { 48 B8 85 60 E4 B2 03 A9 7A 8B B9 AF 31 6B 57 66 BA 69 63 66 41 B8 6B 4B }
        // A8: IID immediate store shared by the Chrome and Brave interfaces; stack offset wildcarded
        $iid = { C7 44 24 ?? 8B 20 F5 1B 66 C7 44 24 ?? 5F 29 }
    condition:
        // the field name plus all three vendor CLSIDs and the IID: one value alone is public and generic
        uint16(0) == 0x5A4D and filesize < 8MB and $field and $iid and 2 of ($chrome, $edge, $brave)
}

rule LodgerStealer_campaign_e4d57f8b22ff_telegram_dead_drop_build
{
    meta:
        author = "somesota"
        description = "Stealer DLL build with the Telegram channel dead drop and the Cloudflare-fronted fallback domain held as cryptify ciphertext, with its loader export and debug identity"
        date = "2026-12-04"
        version = "1"
        level = "campaign"
        sample_sha256 = "e4d57f8b22ff4cee73fa6fc773dde66ab43cdce1fa44017d9fa44089d3479416"
        confidence = "high"
        reference = "LodgerStealer report, Detection and hunting, anchors A4 A7 and Appendix: YARA anchors"
    strings:
        // A4: cryptify ciphertext of the dead-drop URL (23 bytes); the key restarts at each literal, so the bytes depend only on the text
        $dead_drop = { 10 1A 15 03 15 5C 1C 58 17 4B 09 0F 57 1D 11 16 0A 54 02 44 50 3A 03 }
        // A4: cryptify ciphertext of the fallback C2 URL (29 bytes)
        $fallback = { 10 1A 15 03 15 5C 1C 58 10 00 05 06 14 43 17 16 14 08 5C 02 10 4B 07 05 15 54 55 47 55 }
        // A7: PDB file name and GUID of the build, as stored in the debug directory
        $pdb = "payload.pdb" ascii
        $guid = { FE 5B 6D 13 F7 C3 45 47 98 B9 E7 9E E1 4E 85 D0 }
        // A7: loader export name, in the export directory
        $export = "KdMXFBaWQ" ascii fullword
    condition:
        // both network ciphertexts and the build identity: narrow to this build and builds reusing its infrastructure
        uint16(0) == 0x5A4D and filesize < 8MB and $dead_drop and $fallback and $guid and $pdb and $export
}

rule LodgerStealer_campaign_2d751d826271_headless_injector_build
{
    meta:
        author = "somesota"
        description = "Injector build identified by its debug identity and crate path"
        date = "2026-12-04"
        version = "1"
        level = "campaign"
        sample_sha256 = "2d751d8262710815a495fe28ed8eb221cd050228fd1e4ad0e9031c43015b0e7c"
        confidence = "high"
        reference = "LodgerStealer report, Detection and hunting, anchors A6 A7 (injector) and Appendix: YARA anchors"
    strings:
        // A6: Rust crate source path of the injector stage
        $path = "injector\\src\\injector\\syscalls.rs" ascii
        // debug directory: PDB file name and GUID of the build
        $pdb = "app.pdb" ascii
        $guid = { D2 67 72 57 1B 49 A0 49 92 B9 A1 71 79 7A AE B3 }
    condition:
        // three distinct per-build anchors in a PE
        uint16(0) == 0x5A4D and filesize < 8MB and all of them
}
