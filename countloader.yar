// CountLoader rules (PowerShell downloader bot, build wrapped in a script obfuscator).
// Source: the CountLoader report, Detection and hunting and the YARA anchors appendix.
// The script keeps its string literals encoded and renames every function and variable per build,
// so the anchors are the clear-text code features that the code needs whatever the build.

rule CountLoader_family_launcher_template_keys : family
{
    meta:
        author = "somesota"
        description = "CountLoader PowerShell client: launcher template placeholder keys plus the string decoder or the decoder-call shape"
        date = "2026-12-02"
        version = "1"
        level = "family"
        sample_sha256 = "0d8c1d330e928dbde3a74faff60ec90be084277892ebb05c8382efd3cd4db854"
        confidence = "medium"
        reference = "CountLoader report, Detection and hunting, anchors A1 A2 A8"
    strings:
        // Launcher template field keys (32 distinct, quoted, clear in the script): the client's own code
        $enc_a = "'{ENC_UTF16LE}'" ascii
        $enc_b = "'{ENC_SYSNAMES}'" ascii
        $enc_c = "'{ENC_RANDOMNAME}'" ascii
        $enc_any = /'\{ENC_[A-Z0-9_]{2,12}\}'/ ascii
        // String decoder body, generated name before it is not anchored; XOR key may change per build
        $dec = /\(\[byte\[\]\]\$m\)\{\$i=\$m\.Length;while\(\$i -gt 0\)\{\$i--;\$m\[\$i\]=\$m\[\$i\] -bxor [0-9]{1,3}\};\[Text\.Encoding\]::UTF8\.GetString\(\$m\)\}/ ascii
        // Decoder call shape: name, then a byte array mixing decimal, 0xNN and (a+b) items
        $call = /[ (]\w{6,40} @\((\(\d+\+\d+\)|0x[0-9A-Fa-f]{2}|\d+),(\(\d+\+\d+\)|0x[0-9A-Fa-f]{2}|\d+),(\(\d+\+\d+\)|0x[0-9A-Fa-f]{2}|\d+)/ ascii
    condition:
        // plain text script under 2 MB, 3 named template keys among at least 20 keys, and the decoder or many decoder calls
        filesize < 2MB and all of ($enc_a, $enc_b, $enc_c) and #enc_any >= 20 and ($dec or #call >= 100)
}

rule CountLoader_behavior_scheduled_python_launcher : behavior persistence
{
    meta:
        author = "somesota"
        description = "CountLoader client installing a Python launcher re-run by a COM scheduled task (25 minute repeat)"
        date = "2026-12-02"
        version = "1"
        level = "behavior"
        sample_sha256 = "0d8c1d330e928dbde3a74faff60ec90be084277892ebb05c8382efd3cd4db854"
        confidence = "medium"
        reference = "CountLoader report, Reverse guide rows 5.1 and 5.2, anchors A6 A7"
    strings:
        // Task Scheduler repeat intervals, default parameter values of the task builder
        $pt25 = "\"PT25M\"" ascii
        $pt15 = "\"PT15M\"" ascii
        // Scheduler COM trigger and action creation calls
        $trig = "Triggers.Create(9)" ascii
        $act = "Actions.Create(0)" ascii
        // Python runtime executable and launcher default path
        $pyw = "\"pythonw.exe\"" ascii
        $app = "\"$env:USERPROFILE\\App.py\"" ascii
        // Launcher template keys
        $enc = /'\{ENC_[A-Z0-9_]{2,12}\}'/ ascii
    condition:
        // all scheduler anchors, the interpreter name and the template keys of the launcher writer
        filesize < 2MB and all of ($pt25, $pt15, $trig, $act, $pyw, $app) and #enc >= 20
}

rule CountLoader_behavior_task_payload_execution : behavior loader
{
    meta:
        author = "somesota"
        description = "CountLoader client running tasked payloads (MSI, DLL, ZIP, USB spreading) and reaching the system process API by delegate"
        date = "2026-12-02"
        version = "1"
        level = "behavior"
        sample_sha256 = "0d8c1d330e928dbde3a74faff60ec90be084277892ebb05c8382efd3cd4db854"
        confidence = "medium"
        reference = "CountLoader report, Reverse guide rows 8.2 and 8.3, anchors A4 A7"
    strings:
        // MSI task: two string pieces, the variable name between them is generated
        $msi1 = "\"msiexec.exe /i " ascii
        $msi2 = "\" /quiet /qn\"" ascii
        // DLL task command start
        $rdll = "\"rundll32 " ascii
        // ZIP task unpacking through Shell.Application and USB folder
        $copy = "CopyHere" ascii
        $sysdata = "\"SystemData\"" ascii
        // Reflection API binding: Add-Type fallback class, delegate creation, CreateProcessW signature
        $stub = "[PsStub.Win32Native]::" ascii
        $deleg = "::GetDelegateForFunctionPointer(" ascii
        $cpw = " kernel32 CreateProcessW " ascii
    condition:
        // task strings of three task types plus the API binding trio
        filesize < 2MB and all of ($msi1, $msi2, $rdll, $copy, $sysdata) and 2 of ($stub, $deleg, $cpw)
}

rule CountLoader_behavior_c2_message_wrapper : behavior c2
{
    meta:
        author = "somesota"
        description = "CountLoader client C2 transport: random 6-digit XOR key wrapper over WebClient POST plus host profiling by WMI class"
        date = "2026-12-02"
        version = "1"
        level = "behavior"
        sample_sha256 = "0d8c1d330e928dbde3a74faff60ec90be084277892ebb05c8382efd3cd4db854"
        confidence = "medium"
        reference = "CountLoader report, Recipes R3 and Reverse guide row 3, anchor A5"
    strings:
        // R3 key generation: 6 random digits per message
        $key = "Next(100000, 1000000)" ascii
        // R3 mask applied to each UTF-16 unit
        $mask = "-band 0xffff" ascii
        // POST transport call
        $up = "UploadString" ascii
        // Antivirus inventory query, namespace encoded
        $av = " -Class AntiVirusProduct -ErrorAction Stop" ascii
        // Registry security descriptor probe through StdRegProv
        $sd = ".GetSecurityDescriptor(2147483650, " ascii
    condition:
        // key, mask and POST call together, plus one of the two profiling probes
        filesize < 2MB and all of ($key, $mask, $up) and 1 of ($av, $sd)
}

rule CountLoader_campaign_0d8c1d330e92_mix_stand_4_5p : campaign
{
    meta:
        author = "somesota"
        description = "CountLoader 4.5p build with the encoded C2 literal, task prefix literals and version literal of this build"
        date = "2026-12-02"
        version = "1"
        level = "campaign"
        sample_sha256 = "0d8c1d330e928dbde3a74faff60ec90be084277892ebb05c8382efd3cd4db854"
        confidence = "high"
        reference = "CountLoader report, Recipe R1 decoded values, Detection and hunting anchor A11"
    strings:
        // Encoded C2 URL array as written in this build (item forms are per-file, so the exact text is the build marker)
        $c2 = "(connectItemCached @(87,75,(49+26),(40+39),(32+44),0x05,16,0x10,(15+67),86,(60+11),18,76,(48+27),(11+83),(42+39),91,17,73,0x58))" ascii
        // Encoded persistence task prefix array
        $t1 = "(connectItemCached @((68+56),0x7C,83,0x5A,94,0x51,0x5A,(74+3),108,0x4B,80,(38+39),90))" ascii
        // Encoded task-11 prefix array
        $t2 = "(connectItemCached @((37+71),0x5A,(74+3),(14+59),(70+16),92,90,(46+61),0x5E,76,(17+67)))" ascii
        // Encoded version array
        $ver = "(connectItemCached @(11,0x11,10,79))" ascii
    condition:
        // all four literals, they sit in the same function of this build
        filesize < 2MB and all of them
}
