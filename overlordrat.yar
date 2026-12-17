rule OverlordRat_family_command_names
{
    meta:
        author = "somesota"
        description = "Go RAT agent of the Overlord framework: plaintext operator command names kept in the Go string blob (garble does not hide them)"
        date = "2026-12-04"
        version = "1"
        level = "family"
        sample_sha256 = "de05e0fbd6e84c9773e08b6cb121df2ed9eb876b19edfc0d34c12d5d16683147"
        confidence = "medium"
        reference = "OverlordRat report, Detection and hunting, anchor A1 and A2"
    strings:
        // six framework command names, one from each capability group (recovery hook, plugins, update, browser injection, desktop streaming)
        $c1 = "winre_install" ascii
        $c2 = "winre_uninstall" ascii
        $c3 = "plugin_load_http" ascii
        $c4 = "agent_update" ascii
        $c5 = "backstage_start_browser_injected" ascii
        $c6 = "desktop_encoder_capabilities" ascii
        // run of adjacent command names laid out by the linker, same Go string blob
        $r1 = "client_logs_requestclipboard_sync_stop" ascii
    condition:
        // PE of Go size class, five of the six names (names are short and shared by builds), or the run plus three names
        uint16(0) == 0x5A4D and filesize > 5MB and filesize < 80MB and
        (5 of ($c*) or ($r1 and 3 of ($c*)))
}

rule OverlordRat_family_cgo_exports
{
    meta:
        author = "somesota"
        description = "Go RAT agent of the Overlord framework: cgo export directory naming the three media callbacks, with the framework command names"
        date = "2026-12-04"
        version = "1"
        level = "family"
        sample_sha256 = "de05e0fbd6e84c9773e08b6cb121df2ed9eb876b19edfc0d34c12d5d16683147"
        confidence = "medium"
        reference = "OverlordRat report, Detection and hunting, anchor A3"
    strings:
        // export directory names block: DLL name then the three callbacks, NUL separated (A3)
        $exp = { 61 2E 6F 75 74 2E 65 78 65 00 67 6F 44 61 74 61 43 61 6C 6C 62 61 63 6B 00 67 6F 4C 6F 67 43 61 6C 6C 62 61 63 6B 00 67 6F 53 74 6F 70 43 61 6C 6C 62 61 63 6B 00 }
        // two command names so a bare cgo build with the same callback names is not enough
        $c1 = "winre_install" ascii
        $c2 = "plugin_load_http" ascii
        $c3 = "agent_update" ascii
    condition:
        // PE, exports inside the file, and at least two framework command names
        uint16(0) == 0x5A4D and filesize > 5MB and filesize < 80MB and $exp and 2 of ($c*)
}

rule OverlordRat_campaign_de05e0fbd6e8_config
{
    meta:
        author = "somesota"
        description = "OverlordRat build de05e0fbd6e8: baked plaintext config globals (C2 value, mutex, server key pin) and decoy version info"
        date = "2026-12-04"
        version = "1"
        level = "campaign"
        sample_sha256 = "de05e0fbd6e84c9773e08b6cb121df2ed9eb876b19edfc0d34c12d5d16683147"
        confidence = "high"
        reference = "OverlordRat report, Recipe R2 decoded values, Indicators of compromise"
    strings:
        // C2 value of the OVERLORD_SERVER global, plaintext in the Go string data (R2)
        $c2 = "66.78.40.121:5173" ascii
        // random single-instance mutex of this build (R2)
        $mtx = "C2rra8gcBt1DMMLc1i8XjVGR" ascii
        // base64 SHA-256 SPKI pin of the C2 server key (R2)
        $pin = "9j2V6nu2CegKTrMGyw+SCRP+JbVX/HLF51JJgPeIk+g=" ascii
        // decoy version-info company and product, UTF-16 resource strings
        $ver1 = "LuluNotes" wide
        $ver2 = "007 First Light" wide
    condition:
        // PE of Go size class, all three config values, and the decoy resource text
        uint16(0) == 0x5A4D and filesize > 5MB and filesize < 80MB and $c2 and $mtx and $pin and 1 of ($ver*)
}

// Campaign rules with per-build values.

rule OverlordRat_campaign_de05e0fbd6e8_token
{
    meta:
        author = "somesota"
        description = "OverlordRat build de05e0fbd6e8: per-build agent token with the C2 value and server key pin"
        date = "2026-12-04"
        version = "1"
        level = "campaign"
        sample_sha256 = "de05e0fbd6e84c9773e08b6cb121df2ed9eb876b19edfc0d34c12d5d16683147"
        confidence = "high"
        reference = "OverlordRat report, Recipe R2 decoded values"
    strings:
        // agent token global, plaintext in the Go string data
        $tok = "uf1g9pAqMDT8Yp^R99Uc@tamh1NPiHStP^TbkxJwAQ5FtquvWSaJ8JcBW0nVgKmH" ascii
        // C2 value of the same config block
        $c2 = "66.78.40.121:5173" ascii
        // server key pin of the same config block
        $pin = "9j2V6nu2CegKTrMGyw+SCRP+JbVX/HLF51JJgPeIk+g=" ascii
    condition:
        // PE of Go size class, token plus at least one other config value
        uint16(0) == 0x5A4D and filesize > 5MB and filesize < 80MB and $tok and ($c2 or $pin)
}
