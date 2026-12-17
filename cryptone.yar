// CryptOneCrypter rules. Family confidence: high (recipe matches the publicly described
// "CryptOne" crypter, report Attribution section); sample's own stage: high.
// Offsets: file offset = VA - 0x400C00.

rule CryptOneCrypter_family_delphi_formcreate_decoder
{
    meta:
        author = "somesota"
        description = "Delphi 7 crypter stub: FormCreate de-chunk loop, register-based dword decrypt loop and push/ret handover"
        date = "2026-11-20"
        version = "1"
        level = "family"
        sample_sha256 = "84283e597223c0857b113cdb5b74f63eff49f9fa8addab0d759c491cd08b9aa5"
        confidence = "medium"
        reference = "CryptOneCrypter report, Detection and hunting (de-chunk loop, decrypt loop, push/ret handover)"
    strings:
        // de-chunk loop core: advance source/dest by keep/skip sizes (wildcard: stack displacements)
        $s3 = { 8B 45 ?? 01 45 ?? 8B 45 ?? 01 C7 8B 45 ?? 01 C7 EB }
        // decrypt loop core: (dw + i) XOR (key + i), pointer/key in ESI/EDI (wildcard: key, noise immediates)
        $s4a = { 8B 16 89 16 01 1E 8B 7D ?? 81 C7 ?? ?? ?? ?? 03 FB 03 F8 81 EF ?? ?? ?? ?? }
        // decrypt loop tail after StrokePath junk calls
        $s4b = { 31 3E 83 C3 04 83 C6 04 3B 5D ?? 72 }
        // handover: push args, compute entry in buffer, push/ret (FF E2 dead code)
        $s6 = { FF 75 ?? FF 75 ?? FF 75 ?? FF 75 ?? FF 75 ?? FF 35 ?? ?? ?? 00 6A 00 31 D2 03 55 ?? 52 C3 FF E2 }
    condition:
        // MZ header, bounded size, all four loops (shapes occur once each in the sample)
        uint16(0) == 0x5A4D and filesize < 5MB and $s3 and $s4a and $s4b and $s6
}

rule CryptOneCrypter_campaign_known_builds_clear
{
    meta:
        author = "somesota"
        description = "Known CryptOneCrypter builds, public variant: per-build resource type and name loaded by FormCreate, one branch per build"
        date = "2026-11-29"
        version = "3"
        level = "campaign"
        sample_sha256 = "84283e597223c0857b113cdb5b74f63eff49f9fa8addab0d759c491cd08b9aa5"
        confidence = "high"
        reference = "CryptOneCrypter report, Indicators table (resource names)"
    strings:
        // build 84283e597223: resource type/name loaded by FormCreate, stored lowercase
        $b8428_r1 = "rtirtwerqq" ascii fullword
        $b8428_r2 = "tjertier6" ascii fullword
    condition:
        // one branch per build: add a new `or` branch with its own prefix for a future build
        uint16(0) == 0x5A4D and filesize < 5MB and
        (2 of ($b8428_r*))
}

rule CryptOneCrypter_behavior_computed_virtualalloc_pushret
{
    meta:
        author = "somesota"
        description = "Delphi stub resolving VirtualAlloc by GetProcAddress with computed sizes, junk StrokePath delay loop, then push/ret into the heap buffer"
        date = "2026-11-20"
        version = "1"
        level = "behavior"
        sample_sha256 = "84283e597223c0857b113cdb5b74f63eff49f9fa8addab0d759c491cd08b9aa5"
        confidence = "medium"
        reference = "CryptOneCrypter report, Detection and hunting (API combination, junk delay loop, push/ret handover)"
    strings:
        // computed VirtualAlloc size/flags arguments (sub imm), call through TResourceStream-style vtable
        $a1 = { 8B C7 2D ?? ?? ?? ?? 50 8B C6 2D ?? ?? ?? ?? 50 8B C3 8B 10 FF 12 03 45 ?? 50 6A 00 FF 55 }
        // junk loop: push 0 (StrokePath NULL DC) call, dec ebx, jnz
        $a2 = { BB ?? ?? ?? ?? 6A 00 E8 ?? ?? ?? ?? 4B 75 F6 }
        // push/ret handover
        $a3 = { 6A 00 31 D2 03 55 ?? 52 C3 FF E2 }
        $v = "VirtualAlloc" ascii fullword
        $k = "kernel32" ascii fullword
        $sp = "StrokePath" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and $a1 and #a2 >= 2 and $a3 and all of ($v, $k, $sp)
}

// Campaign rules with per-build values.

rule CryptOneCrypter_campaign_known_builds
{
    meta:
        author = "somesota"
        description = "Known CryptOneCrypter builds: exact constant setup and decrypt-loop key immediates"
        date = "2026-11-28"
        version = "2"
        level = "campaign"
        sample_sha256 = "84283e597223c0857b113cdb5b74f63eff49f9fa8addab0d759c491cd08b9aa5"
        confidence = "high"
        reference = "CryptOneCrypter report, Detection and hunting (chunk sizes, decrypt loop head, handover offset); Indicators table (resource names, constants)"
    strings:
        // build 84283e597223: resource type/name loaded by FormCreate, stored lowercase
        $b8428_r1 = "rtirtwerqq" ascii fullword
        $b8428_r2 = "tjertier6" ascii fullword
        // key seed 0x8A0E, chunk sizes 0xDC / 0x15, VirtualAlloc flag arithmetic 0x210D/0x166B
        $b8428_s0 = { C7 45 ?? 0E 8A 00 00 C7 45 ?? DC 00 00 00 C7 45 ?? 15 00 00 00 BE 0D 21 00 00 BF 6B 16 00 00 }
        // decrypt loop head: key noise 0x51612 and add 0x8A58A (R1 key base 0x92F98)
        $b8428_s4 = { B8 12 16 05 00 8B 16 89 16 01 1E 8B 7D ?? 81 C7 8A A5 08 00 }
        // Sleep(0x1479) then junk loop count 0x1EF6154
        $b8428_s2 = { 68 79 14 00 00 E8 ?? ?? ?? ?? BB 54 61 EF 01 6A 00 E8 }
        // handover offset 0x2E4A0 - 0x1000 = 0x2D4A0
        $b8428_s5 = { BA 00 10 00 00 B8 A0 E4 02 00 03 45 ?? 2B C2 83 C0 04 }
    condition:
        // one branch per build: add a new `or` branch with its own prefix for a future build
        uint16(0) == 0x5A4D and filesize < 5MB and
        ( ( all of ($b8428_r*) and 3 of ($b8428_s*) ) )
}
