// DarkCoreRat family rules. Toolkit of three stages: injector, implant (assessed a
// DarkCore build, high, from five code traits) and watchdog DLL. Family confidence: medium for
// the cross-build claim, since one build of each stage is known; only code constants, format
// strings, export names and algorithm bytes are used, never a per-build value.

import "pe"

rule DarkCoreRat_family_implant_core
{
    meta:
        author = "somesota"
        description = "DarkCore-style x64 implant: Dc* exports, toolkit format strings, XOR-0x17 handshake label, config decryptor loop"
        date = "2026-12-01"
        version = "1"
        level = "family"
        sample_sha256 = "9f9ecd851753b3c8455d0f57c602800532397c6862f1a65b3cccef860a97bfa3"
        confidence = "medium"
        reference = "DarkCoreRat report, Detection and hunting, anchors A1 A4 A5 A6 A9"
        tags = "family"

    strings:
        // A1: export names of the implant export directory, with the DLL name of that directory
        $x1 = "DcInjEntry" fullword
        $x2 = "DcCloakProcess" fullword
        $x3 = "DcHjAct" fullword
        $x4 = "DcHjSet" fullword
        $x5 = "client_stub.exe" fullword
        // A5: toolkit format strings of the injected mode, one author prefix (dc, Wct)
        $f1 = "WctSync_%lu"
        $f2 = "%swctk.dat"
        $f3 = "%swcti.dat"
        $f4 = "dc%08lx%04x.dll"
        $f5 = "INJ-%08lX-%08lX"
        $f6 = "::dcscript::"
        $f7 = "::__DCPS_END__::"
        // A6: handshake proof label darkcorehandshake, stored XOR 0x17 (decoder single-byte XOR)
        $h = { 73 76 65 7C 74 78 65 72 7F 76 79 73 64 7F 76 7C 72 }
        // A4: mask turning a stub header into DARKCORE01
        $m = { 5A 71 83 4E 66 29 B3 C8 D1 E7 }
        // A9: config decryptor loop, xor with rol8(key[i&31], i%7); wildcards on the image-relative
        // displacements, the config bound and the jump offset
        $d = { 45 33 D2 4C 8D 1D ?? ?? ?? ?? 41 8B C2 83 E0 1F 45 8A 84 03 ?? ?? ?? ?? B8 25 49 92 24 41 F7 E2 41 8B C2 2B C2 D1 E8 03 C2 41 8B D2 C1 E8 02 6B C0 07 2B D0 }
    condition:
        // PE under 4 MB; either the export names with the toolkit strings, or the decryptor with
        // the handshake label or mask
        uint16(0) == 0x5A4D and filesize < 4MB and pe.is_64bit() and
        (
            (3 of ($x*) and 3 of ($f*)) or
            ($d and ($h or $m) and 2 of ($f*))
        )
}

rule DarkCoreRat_family_injector_stage
{
    meta:
        author = "somesota"
        description = "Injector stage of the DarkCoreRat toolkit: .icfg configuration magic, syscall-class log text, injector log name, DcInjEntry hand-over"
        date = "2026-12-01"
        version = "1"
        level = "family"
        sample_sha256 = "ba33298a155be901fd0b821927e8c12d964e380235132d1eb29e19b9874ba13c"
        confidence = "medium"
        reference = "DarkCoreRat report, Reverse guide rows 1 7 8, Indicators table (injector rows)"
        tags = "family"

    strings:
        // configuration magic of the .icfg section, compared by the loader
        $c1 = "WCTIJCFG01" fullword
        $c2 = ".icfg" fullword
        // injector log texts and path format
        $l1 = "InjSyscall::Init"
        $l2 = "%sdc_inj.log"
        $l3 = "[+] Injection armed"
        // implant export the injector jumps to
        $e = "DcInjEntry"

    condition:
        // PE under 2 MB, magic plus the export name and two log traits
        uint16(0) == 0x5A4D and filesize < 2MB and $c1 and $e and 2 of ($l*) and $c2
}

rule DarkCoreRat_family_watchdog_dll
{
    meta:
        author = "somesota"
        description = "Watchdog DLL of the DarkCoreRat toolkit: rolling-key XOR string decoder, FNV-1a mutex name block, name-prefix and stop-file strings"
        date = "2026-12-01"
        version = "1"
        level = "family"
        sample_sha256 = "cfdf6020c5ae8e46f06fda23a1a79012fcbd95fdc57078bce07bd6dfceeb85f7"
        confidence = "medium"
        reference = "DarkCoreRat report, Reverse guide rows 2 5, Recipe R1 and R2 of the watchdog"
        tags = "family"

    strings:
        // string decoder: key (i*7 + 0x5C), wildcards on RVAs, store offset and length
        $a = { 41 0F BE C0 6B C8 07 80 C1 5C 43 32 8C 01 ?? ?? ?? ?? 42 88 4C 04 ?? 41 FF C0 41 83 F8 ?? 72 E0 }
        // mutex name: path normalisation then FNV-1a step (basis 0x811C9DC5 seen separately)
        $b = { 80 FA 2F 0F B6 C2 B9 5C 00 00 00 0F 44 C1 41 FF C1 0F B6 C0 41 33 C2 44 69 D0 93 01 00 01 }
        // contiguous mutex prefixes and stop-file extension, 16-byte slots
        $s = { 4C 6F 63 61 6C 5C 57 44 53 00 [6] 4C 6F 63 61 6C 5C 57 44 50 52 4F 44 00 [3] 2E 77 63 74 75 00 }

    condition:
        // small PE DLL; decoder with either mutex block or the string slots
        uint16(0) == 0x5A4D and filesize < 100KB and pe.is_dll() and $a and ($b or $s)
}
