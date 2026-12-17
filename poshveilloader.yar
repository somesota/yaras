// PoshVeilLoader detection rules (family reference). Single published build (64-bit Rust
// downloader, 394,010 B); the family level rests on code and data traits of that build only.
// Anchors survive stripping of the symbol table; the per-build script URL is not used.

import "pe"

rule PoshVeilLoader_family_rust_ps_launcher : family
{
  meta:
    author = "somesota"
    description = "Rust launcher that runs a hidden PowerShell downloading and executing a remote script, with a fake installer window"
    date = "2026-12-03"
    version = "1"
    level = "family"
    sample_sha256 = "10c9ba2db91efe3f81181b3f0c9265c3297868a3d68131ba828b0640063d963a"
    confidence = "medium"
    reference = "PoshVeilLoader report, Detection and hunting, command template and decoy window anchors"
  strings:
    // Command template pieces (Rust format literals, length bytes c0 34 / c0 19 as emitted by rustc); the URL slot between them is per build and left out
    $cmd1 = { 01 22 C0 34 22 20 2D 4E 6F 50 72 6F 66 69 6C 65 20 2D 45 78 65 63 75 74 69 6F 6E 50 6F 6C 69 63 79 20 42 79 70 61 73 73 20 2D 43 6F 6D 6D 61 6E 64 20 22 69 77 72 20 27 }
    $cmd2 = { C0 19 27 20 2D 55 73 65 42 61 73 69 63 50 61 72 73 69 6E 67 20 7C 20 69 65 78 22 }
    // PowerShell path template appended to the system directory (length byte c0 26)
    $ps = { C0 26 5C 57 69 6E 64 6F 77 73 50 6F 77 65 72 53 68 65 6C 6C 5C 76 31 2E 30 5C 70 6F 77 65 72 73 68 65 6C 6C 2E 65 78 65 }
    // Decoy installer window: title, class and status texts, packed back to back in .rdata without NULs, so no fullword
    $ui1 = "Install in progress"
    $ui2 = "InstallWnd"
    $ui3 = "Could not start setup"
    $ui4 = "Preparing setup..."
  condition:
    // PE, small file; the command template (both ends) and path template identify the launcher, and two decoy strings tie it to the fake installer
    uint16(0) == 0x5A4D and filesize < 2MB and $cmd1 and $cmd2 and $ps and 2 of ($ui*)
}

rule PoshVeilLoader_campaign_10c9ba2db91e_script_url : campaign
{
  meta:
    author = "somesota"
    description = "PoshVeilLoader build with the hardcoded next-stage script URL on the random-looking domain and the fixed decoy window class"
    date = "2026-12-03"
    version = "1"
    level = "campaign"
    sample_sha256 = "10c9ba2db91efe3f81181b3f0c9265c3297868a3d68131ba828b0640063d963a"
    confidence = "high"
    reference = "PoshVeilLoader report, Detection and hunting, script URL and Indicators table"
  strings:
    // Per-build script URL, plaintext in .rdata (0x3a101), the report's network indicator
    $url = "https://kryaznokduek.com/6abb8adb1feb5873.ps1"
    // Decoy window class of the fake installer, same build and toolkit
    $cls = "InstallWnd"
    // Command template tail, ties the URL to the PowerShell launch
    $cmd = { C0 19 27 20 2D 55 73 65 42 61 73 69 63 50 61 72 73 69 6E 67 20 7C 20 69 65 78 22 }
  condition:
    // PE, small file; the URL and the launcher traits must all be present, a bare URL in a document is not enough
    uint16(0) == 0x5A4D and filesize < 2MB and all of them
}
