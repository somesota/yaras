// GCleanerLoader detection rules (family reference; family assessment is "GCleaner"
// pay-per-install loader, high confidence by the report's decision; the rules' own
// confidence meta stays per anchor and reflects a single tested build).
// Validated on the native PE32 build published in this report (174,080 B).
// Byte patterns: code shapes taken from disassembly, with the XOR key, lengths,
// absolute addresses and IAT slots wildcarded.

import "pe"

rule GCleanerLoader_family_xor_string_decoders : family
{
  meta:
    author = "somesota"
    description = "Compile-time XOR string decoders (single imm8 key per build) as emitted for hidden C2 and path strings"
    date = "2026-11-21"
    version = "1"
    level = "family"
    sample_sha256 = "d3b3a4973f2513fc0513039eab279fc808fcb48ce4ce3a0bc5c3b734217cafaf"
    confidence = "medium"
    reference = "GCleanerLoader report, Detection and hunting, anchors A1 A2"
  strings:
    // A1: helper decoder, 11 copies in the build; key and string length wildcarded
    $a1 = { 80 79 ?? 00 74 0C 33 C0 80 34 08 ?? 40 83 F8 ?? 72 F6 8B C1 C3 }
    // A2: inline decoder on a global buffer; key, address and length wildcarded
    $a2 = { 80 3D ?? ?? ?? ?? 00 74 0F (33 C0 | 8B C3) 80 B0 ?? ?? ?? ?? ?? 40 83 F8 ?? 72 F3 }
  condition:
    // PE header check and size bound; both decoder families repeated as in the string template
    uint16(0) == 0x5A4D and filesize < 1MB and #a1 >= 5 and #a2 >= 4
}

rule GCleanerLoader_family_deaddrop_decode_aes_stage : family
{
  meta:
    author = "somesota"
    description = "Dead-drop substitution table code plus CryptoAPI SHA-256 / AES-128 key derivation and export-lookup gate of the in-memory DLL stage"
    date = "2026-11-21"
    version = "1"
    level = "family"
    sample_sha256 = "d3b3a4973f2513fc0513039eab279fc808fcb48ce4ce3a0bc5c3b734217cafaf"
    confidence = "medium"
    reference = "GCleanerLoader report, Detection and hunting, anchors A3 A4 A9"
  strings:
    // A3: substitution table "A1B2..H8" loaded then "I9J0" and "K." immediates (the 22-char string is never contiguous)
    $a3_code = { 0F 28 05 ?? ?? ?? ?? 6A 08 59 F3 AB 8D 45 ?? C7 45 ?? 49 39 4A 30 8D 4D ?? 66 C7 45 ?? 4B 2E }
    $a3_tab  = "A1B2C3D4E5F6G7H8" ascii
    // A4: CRYPT_VERIFYCONTEXT, PROV_RSA_AES, CryptAcquireContextW, CALG_SHA_256, CryptCreateHash (frame offsets and IAT slots wildcarded)
    $a4_ctx  = { 68 00 00 00 F0 89 85 ?? ?? ?? ?? 8D 45 ?? 6A 18 F3 A5 50 33 FF 8D 45 ?? 57 50 FF 15 ?? ?? ?? ?? 85 C0 }
    // A4: CALG_AES_128 with CryptDeriveKey
    $a4_key  = { 68 0E 66 00 00 FF 75 ?? FF 15 ?? ?? ?? ?? }
    // A9: export lookups by ordinal 0, ordinal 0xFF, then by name (MemoryGetProcAddress)
    $a9_exp  = { 33 D2 8B CE E8 ?? ?? ?? ?? 85 C0 75 ?? BA FF 00 00 00 8B CE E8 ?? ?? ?? ?? 85 C0 75 ?? BA ?? ?? ?? ?? 8B CE E8 ?? ?? ?? ?? 8B F8 85 FF 75 }
  condition:
    // PE header check and size bound; the decode table code with the crypto sequence, or the three-lookup gate with the crypto sequence
    uint16(0) == 0x5A4D and filesize < 1MB and $a4_ctx and $a4_key and ($a3_code or ($a3_tab and $a9_exp))
}

rule GCleanerLoader_campaign_d3b3a4973f25_mixthree_drive_deaddrop : campaign
{
  meta:
    author = "somesota"
    description = "Build with campaign tag mixthree, Google Drive dead-drop file id, export updateSW and dropped-file alphabet"
    date = "2026-11-21"
    version = "1"
    level = "campaign"
    sample_sha256 = "d3b3a4973f2513fc0513039eab279fc808fcb48ce4ce3a0bc5c3b734217cafaf"
    confidence = "high"
    reference = "GCleanerLoader report, Detection and hunting, anchors A6 A7 A9"
  strings:
    // A7: dead-drop URL template with the per-campaign file id
    $drive = "drive.usercontent.google.com/download?id=1YBVIDkZgygNfUU2rbJXXCYdrzay5rMdY&export=download&authuser=0&confirm=t" ascii
    // A9: export name called on the downloaded DLL (per build or version)
    $exp = "updateSW" ascii fullword
    // A6: random directory name alphabet
    $alpha = "0J7EFGABCeuvdDK489SEV56ewf332Nd123sfeW4werf5FDGwYZRtwz" ascii
    // campaign tag, plaintext in .rdata
    $tag = "mixthree" ascii fullword
  condition:
    // PE header check; the file id, export name, tag and dropped-file alphabet together
    uint16(0) == 0x5A4D and filesize < 1MB and $drive and $exp and $alpha and $tag
}

rule GCleanerLoader_behavior_c2_http_stager : behavior c2 downloader
{
  meta:
    author = "somesota"
    description = "WinINet stager that sends the fixed browser-like header set with ru-RU Accept-Language, fetches a Google Drive dead drop and decrypts a DLL with CryptoAPI AES-128"
    date = "2026-11-21"
    version = "1"
    level = "behavior"
    sample_sha256 = "d3b3a4973f2513fc0513039eab279fc808fcb48ce4ce3a0bc5c3b734217cafaf"
    confidence = "medium"
    reference = "GCleanerLoader report, Detection and hunting, anchors A4 A7 A8"
  strings:
    // A8: four request headers added with HttpAddRequestHeadersA
    $h1 = "Accept: text/html, application/xml;q=0.9, application/xhtml+xml, image/png, image/jpeg, image/gif, image/x-xbitmap, */*;q=0.1" ascii
    $h2 = "Accept-Language: ru-RU,ru;q=0.9,en;q=0.8" ascii
    $h3 = "Accept-Charset: iso-8859-1, utf-8, utf-16, *;q=0.1" ascii
    $h4 = "Accept-Encoding: deflate, gzip, x-gzip, identity, *;q=0" ascii
    // A7: dead-drop host and path template (file id not used here)
    $drive = "drive.usercontent.google.com/download?id=" ascii
    // A4: CryptoAPI SHA-256 and AES-128 constants
    $aes = { 68 0E 66 00 00 FF 75 ?? FF 15 ?? ?? ?? ?? }
    // provider name used with CryptAcquireContextW
    $prov = "Microsoft Enhanced RSA and AES Cryptographic Provider" wide
  condition:
    // PE with WinINet and CryptoAPI imports, header set (3 of 4), dead-drop template and key derivation
    uint16(0) == 0x5A4D and filesize < 1MB and
    pe.imports("wininet.dll", "HttpAddRequestHeadersA") and pe.imports("advapi32.dll", "CryptDeriveKey") and
    3 of ($h*) and $drive and $aes and $prov
}

// Rules for sample 3eb383f192c4 (stock AutoHotkey compiled-script beacon). The report records code
// membership in the GCleanerLoader loader as refuted and an operator-level link as medium: the
// rules below describe the beacon script and its panel request grammar, never the loader's code.

rule GCleanerLoader_family_ahk_panel_beacon : family
{
  meta:
    author = "somesota"
    description = "Compiled AutoHotkey executable whose script resource is a bare WinHttp GET to a panel check-in path with s and substr keys (operator-level link to the GCleaner pay-per-install panel, not the loader code)"
    date = "2026-12-05"
    version = "1"
    level = "family"
    sample_sha256 = "3eb383f192c4a3b30d7fbb6d34238a49c6969597bb286de790df2709f2a26343"
    confidence = "medium"
    reference = "GCleanerLoader report, Detection and hunting, anchors A1 A4 A5"
  strings:
    // A1: Ahk2Exe script resource name, UTF-16LE (VA 0x4A9704); container only, shared by every compiled script
    $res = ">AUTOHOTKEY SCRIPT<" wide
    // A4: panel check-in grammar, route with s and substr keys; tag values wildcarded by the regex
    $path = /\/success\?s=[A-Za-z0-9_]{1,24}&substr=[A-Za-z0-9_]{1,24}/ ascii
    // A5: WinHttp COM request object created by the script
    $com = "ComObjCreate(\"WinHttp.WinHttpRequest.5.1\")" ascii
  condition:
    // PE header and size bound; container, panel grammar and COM client together, never the container alone
    uint16(0) == 0x5A4D and filesize < 3MB and all of them
}

rule GCleanerLoader_campaign_3eb383f192c4_ahk_beacon_zzzztest_four : campaign
{
  meta:
    author = "somesota"
    description = "AutoHotkey beacon build with the hardcoded check-in host, the tag pair zzzztest and four, and the script's HTTP-object variable name"
    date = "2026-12-05"
    version = "1"
    level = "campaign"
    sample_sha256 = "3eb383f192c4a3b30d7fbb6d34238a49c6969597bb286de790df2709f2a26343"
    confidence = "high"
    reference = "GCleanerLoader report, Detection and hunting, anchors A3 A4"
  strings:
    // A3 and A4: host and beacon path in the script resource (file 0xD9EED)
    $url = "109.238.86.13/success?s=zzzztest&substr=four" ascii
    // per-build script identifier of the HTTP object
    $var = "pppisx" ascii fullword
    // A1: script resource name, UTF-16LE
    $res = ">AUTOHOTKEY SCRIPT<" wide
  condition:
    // PE header and size bound; all three anchors, the URL alone is shared by other builds' traffic
    uint16(0) == 0x5A4D and filesize < 3MB and all of them
}

rule GCleanerLoader_behavior_ahk_http_checkin : behavior c2
{
  meta:
    author = "somesota"
    description = "Compiled AutoHotkey script that creates a WinHttp COM object, sends one asynchronous GET, waits for the reply and exits"
    date = "2026-12-05"
    version = "1"
    level = "behavior"
    sample_sha256 = "3eb383f192c4a3b30d7fbb6d34238a49c6969597bb286de790df2709f2a26343"
    confidence = "high"
    reference = "GCleanerLoader report, Detection and hunting, anchors A1 A5"
  strings:
    // A1: script resource name, UTF-16LE
    $res = ">AUTOHOTKEY SCRIPT<" wide
    // A5: COM request creation and the GET, Send, WaitForResponse, ExitApp sequence of the script (Reverse guide rows 4-7)
    $com = "ComObjCreate(\"WinHttp.WinHttpRequest.5.1\")" ascii
    $get = ".Open(\"GET\", \"http://" ascii
    $seq = /\.Send\(\)\r?\n[A-Za-z0-9_]+\.WaitForResponse\(\)\r?\nExitApp/ ascii
  condition:
    // PE header and size bound; the check-in sequence inside the AutoHotkey container
    uint16(0) == 0x5A4D and filesize < 3MB and all of them
}
