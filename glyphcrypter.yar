// GlyphCrypter family rules. Anchors are code shapes of the payload decoder
// that the crypter needs whatever the build. Per-build seeds are wildcarded.

rule GlyphCrypter_family_symbol_codec
{
    meta:
        author = "somesota"
        description = "GlyphCrypter payload symbol-pair codec: fmix32 hash block with wildcarded seed"
        date = "2026-12-03"
        version = "1"
        level = "family"
        sample_sha256 = "de9afebebe189478ff118e9391fe15582ea1cd5e2deee97b3eb85f4bffabac95"
        confidence = "high"
        reference = "GlyphCrypter report, Recipe R1 codecs, Detection and hunting"
    strings:
        // Symbol codec block of Recipe R1: (i+1) xor seed, then the three fmix32 multipliers
        // and shifts 17, 13, 15, ending with xor dl,al. The seed (4 bytes after 0x35) differs per build.
        $codec = { 41 8D 40 01 35 ?? ?? ?? ?? 69 C8 CF E9 88 DB 8B C1 C1 E8 11 33 C1 69 C8 F3 9B 11 08 8B C1 C1 E8 0D 33 C1 69 C8 2D 31 3F E2 8B C1 C1 E8 0F 33 C1 32 D0 }
    condition:
        // PE header check, size bound, one unique block
        uint16(0) == 0x5A4D and filesize < 10MB and $codec
}

rule GlyphCrypter_family_unwrap_magics
{
    meta:
        author = "somesota"
        description = "GlyphCrypter payload unwrap routine: byte-wise compare of the LZ and page-dedup wrapper magics"
        date = "2026-12-03"
        version = "1"
        level = "family"
        sample_sha256 = "de9afebebe189478ff118e9391fe15582ea1cd5e2deee97b3eb85f4bffabac95"
        confidence = "high"
        reference = "GlyphCrypter report, Recipe R1 step 6, Detection and hunting"
    strings:
        // LZ wrapper magic 56 71 02 05 compared after cmp ebx,8; jne displacements wildcarded
        $lz = { 83 FB 08 0F 82 ?? ?? ?? ?? 80 3F 56 0F 85 ?? ?? ?? ?? 80 7F 01 71 0F 85 ?? ?? ?? ?? 80 7F 02 02 0F 85 ?? ?? ?? ?? 80 7F 03 05 }
        // page-dedup wrapper magic 57 74 06 36 compared after cmp ebx,0x14
        $dd = { 83 FB 14 0F 82 ?? ?? ?? ?? 80 3F 57 0F 85 ?? ?? ?? ?? 80 7F 01 74 0F 85 ?? ?? ?? ?? 80 7F 02 06 0F 85 ?? ?? ?? ?? 80 7F 03 36 }
    condition:
        // both wrappers sit in one function; either confirms the routine, a PE header and size bound limit noise
        uint16(0) == 0x5A4D and filesize < 10MB and any of them
}
