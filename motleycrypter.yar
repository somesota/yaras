import "pe"

// MotleyCrypter rules. In-process decrypt-and-run crypter delivered as a UPX-packed 32-bit DLL (two builds).
// Packed rules scan the file as shipped; the unpacked rule needs the decompressed image (overwritten UPX header repaired first).

rule MotleyCrypter_family_tampered_upx_header : family
{
    meta:
        author = "somesota"
        description = "MotleyCrypter packed DLL: UPX 4.2 header whose magic was overwritten by the version text, UPX section names kept, no UPX magic anywhere"
        date = "2026-12-06"
        version = "1"
        level = "family"
        sample_sha256 = "0a56cc81e1a09a539e89c8877930be0839787cea912c2fbea9f50461e7a3b11d,acd9904f26e0a4a37e672086d51e063d7bd1800e0031511ac43d41b86bdf6f50"
        confidence = "medium"
        reference = "MotleyCrypter report, Detection and hunting, anchor A1"
    strings:
        // UPX section names are still present although the packer magic is gone
        $s0 = "UPX0" fullword
        $s1 = "UPX1" fullword
        // stock packer magic, must be absent (the header was overwritten)
        $magic = "UPX!"
    condition:
        // MZ DLL of moderate size; "4.2." at 0x1F0 (letters after it change per build), zero bytes at 0x1F9-0x1FA, method byte 0x0E (LZMA) at 0x1FB
        uint16(0) == 0x5a4d and filesize > 1MB and filesize < 40MB
        and uint32(0x1F0) == 0x2e322e34 and uint16(0x1F9) == 0 and uint8(0x1FB) == 0x0e
        and $s0 and $s1 and not $magic
}

rule MotleyCrypter_family_export_layout : family
{
    meta:
        author = "somesota"
        description = "MotleyCrypter packed DLL: plaintext export directory with the toolkit's export names and a block of licensing-library lookalike names"
        date = "2026-12-06"
        version = "1"
        level = "family"
        sample_sha256 = "0a56cc81e1a09a539e89c8877930be0839787cea912c2fbea9f50461e7a3b11d,acd9904f26e0a4a37e672086d51e063d7bd1800e0031511ac43d41b86bdf6f50"
        confidence = "medium"
        reference = "MotleyCrypter report, Detection and hunting, anchor A7"
    strings:
        // export names present in both builds (export template and patch helper)
        $e0 = "ModuleMain2" fullword
        $e1 = "ApplyBspatch" fullword
        $e2 = "HostMainLoop" fullword
        // 25 lookalike names of a licensing library, prefix only because the suffixes follow a list
        $sntl = "sntl_licensing_"
    condition:
        // DLL file; all three toolkit names plus most of the 25 lookalike names (threshold 20 leaves room for a rebuild)
        uint16(0) == 0x5a4d and filesize > 1MB and filesize < 40MB
        and pe.is_dll() and all of ($e*) and #sntl >= 20
}

rule MotleyCrypter_family_unpacked_string_decrypt : family
{
    meta:
        author = "somesota"
        description = "MotleyCrypter decompressed image: flattened-dispatcher seed instructions and the string-decryption call shape repeated at about a thousand sites"
        date = "2026-12-06"
        version = "1"
        level = "family"
        sample_sha256 = "0a56cc81e1a09a539e89c8877930be0839787cea912c2fbea9f50461e7a3b11d,acd9904f26e0a4a37e672086d51e063d7bd1800e0031511ac43d41b86bdf6f50"
        confidence = "medium"
        reference = "MotleyCrypter report, Detection and hunting, anchors A3 A5"
    strings:
        // dispatcher seed 0xabcd1234 (anchor A5): same 14 bytes in both builds, jump displacement after them differs and is wildcarded
        $seed = { 8b 5c 24 0c 31 c9 c7 44 24 18 34 12 cd ab eb ?? }
        // string decrypt call (anchor A3): three pushes (length 0x0c, ciphertext size, ciphertext and key addresses wildcarded), then output buffer lea and call
        $dec = { 6a 0c 68 ?? ?? ?? ?? ( 6a ?? | 68 ?? ?? ?? ?? ) 68 ?? ?? ?? ?? ( 8d 45 ?? 50 e8 | 8d 84 24 ?? ?? ?? ?? 50 e8 | 8d 44 24 ?? 50 e8 ) }
    condition:
        // PE DLL image; seed once, decrypt call with these lea forms at 809 and 800 sites in the two builds (floor 300 for rebuilds)
        uint16(0) == 0x5a4d and filesize > 2MB and filesize < 60MB
        and #seed == 1 and #dec >= 300
}

rule MotleyCrypter_campaign_0a56cc81e1a0_decoy_version : campaign
{
    meta:
        author = "somesota"
        description = "MotleyCrypter build with the overwritten UPX header letters and the decoy version strings of this build"
        date = "2026-12-06"
        version = "1"
        level = "campaign"
        sample_sha256 = "0a56cc81e1a09a539e89c8877930be0839787cea912c2fbea9f50461e7a3b11d"
        confidence = "high"
        reference = "MotleyCrypter report, Detection and hunting, anchors A1 A2"
    strings:
        // overwritten UPX header at 0x1F0, build letters included
        $hdr = { 34 2e 32 2e 50 4d 59 42 00 00 00 0e }
        // decoy company and internal name of the version resource (UTF-16LE)
        $v0 = "Kiluck Bolbonac GmbH" wide fullword
        $v1 = "rpcingservinfos" wide fullword
    condition:
        // all three distinct anchors, header at its fixed offset
        uint16(0) == 0x5a4d and filesize < 40MB and $hdr at 0x1F0 and $v0 and $v1
}

rule MotleyCrypter_campaign_acd9904f26e0_decoy_version : campaign
{
    meta:
        author = "somesota"
        description = "MotleyCrypter build with the overwritten UPX header letters and the decoy version strings of this build"
        date = "2026-12-06"
        version = "1"
        level = "campaign"
        sample_sha256 = "acd9904f26e0a4a37e672086d51e063d7bd1800e0031511ac43d41b86bdf6f50"
        confidence = "high"
        reference = "MotleyCrypter report, Detection and hunting, anchors A1 A2"
    strings:
        // overwritten UPX header at 0x1F0, build letters included
        $hdr = { 34 2e 32 2e 6c 64 6f 00 00 00 00 0e }
        // decoy company and internal name of the version resource (UTF-16LE)
        $v0 = "Rateblutin GmbH" wide fullword
        $v1 = "aspackdrope" wide fullword
    condition:
        // all three distinct anchors, header at its fixed offset
        uint16(0) == 0x5a4d and filesize < 40MB and $hdr at 0x1F0 and $v0 and $v1
}
