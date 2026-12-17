// IpBoundCrypter: PowerShell crypter whose payload key is the host public IPv4 (report: IpBoundCrypter)
// Text is UTF-16LE with BOM, hence every string is wide.

rule IpBoundCrypter_family_helpers_and_handover
{
    meta:
        author = "somesota"
        description = "PowerShell crypter script: XOR byte-array name decoder, LE64 counter helper, reflection invoker and in-memory scriptblock handover"
        date = "2026-12-02"
        version = "1"
        level = "family"
        sample_sha256 = "30b5ee6ac65b8b0229ef3a9acae836d97e20e2774187a069622bdbae874c4737"
        confidence = "medium"
        reference = "IpBoundCrypter report, Recipes R1 and R3, Reverse guide rows 1 and 8"
    strings:
        // string-hiding decoder (Recipe R1): loop from the last byte, XOR with a per-build key (digits wildcarded), UTF-8 decode; function and variable names are random per build
        $dec = /function [A-Za-z0-9_]{3,40}\(\[byte\[\]\]\$b\)\{\$i=\$b\.Length;while\(\$i -gt 0\)\{\$i--;\$b\[\$i\]=\$b\[\$i\] -bxor [0-9]{1,3}\};\[Text\.Encoding\]::UTF8\.GetString\(\$b\)\}/ wide
        // LE64 counter encoder used by the SHA-256 keystream (Recipe R3 step 4)
        $le64 = "$o=@();0..7|ForEach-Object{$o+=[byte](($v -shr ($_*8)) -band 0xFF)};[byte[]]$o}" wide
        // reflection invoker: static method found by name and parameter count (Reverse guide row 1)
        $refl = "foreach($m in $t.GetMethods()){if($m.Name -eq $n -and $m.GetParameters().Count -eq $p.Count){return $m.Invoke($null,$p)}}" wide
        // in-memory handover trampoline (Reverse guide row 8)
        $hand = "& ([scriptblock]::Create($args[0])) @args" wide
    condition:
        // UTF-16LE BOM, script-sized file; decoder shape plus two of the other three helpers
        uint16(0) == 0xFEFF and filesize < 5MB and $dec and 2 of ($le64, $refl, $hand)
}

rule IpBoundCrypter_behavior_ip_keyed_decryption
{
    meta:
        author = "somesota"
        description = "PowerShell stage that fetches the public IPv4 from echo services (TLS 1.0-1.2, 9 s timeout, 4-part check) and uses it as decryption key before a scriptblock handover"
        date = "2026-12-02"
        version = "1"
        level = "behavior"
        sample_sha256 = "30b5ee6ac65b8b0229ef3a9acae836d97e20e2774187a069622bdbae874c4737"
        confidence = "medium"
        reference = "IpBoundCrypter report, Reverse guide rows 4 to 8, ATT&CK T1480.001 and T1016"
    strings:
        // TLS 1.0, 1.1, 1.2 enabled before the lookup (row 4, L23)
        $tls = "SecurityProtocol = 192 -bor 768 -bor 3072" wide
        // hidden Invoke-RestMethod called with a 9 s timeout and stop on error (row 4.1)
        $get = "-TimeoutSec 9 -ErrorAction Stop" wide
        // reply accepted when it splits into four parts on a dot (row 4.2)
        $four = ".Split('.')).Count -eq 4" wide
        // digest check failure and handover (rows 7.1, 8)
        $fail = /throw 'Error: statusCode [0-9]{4,8}'/ wide
        $hand = "& ([scriptblock]::Create($args[0])) @args" wide
    condition:
        // all five: echo lookup three traits, failure throw and handover together mean IP-keyed decrypt-and-run
        uint16(0) == 0xFEFF and filesize < 5MB and all of them
}

rule IpBoundCrypter_campaign_30b5ee6ac65b_status_codes
{
    meta:
        author = "somesota"
        description = "Build of the IpBoundCrypter sample 30b5ee6ac65b: its two status codes and console messages"
        date = "2026-12-02"
        version = "1"
        level = "campaign"
        sample_sha256 = "30b5ee6ac65b8b0229ef3a9acae836d97e20e2774187a069622bdbae874c4737"
        confidence = "high"
        reference = "IpBoundCrypter report, Indicators of compromise, Code and data constants"
    strings:
        // no-reply stop code (Reverse guide row 4.3)
        $c1 = "Error: statusCode 904771" wide
        // wrong-key or digest-mismatch stop code (row 7.1)
        $c2 = "Error: statusCode 932194" wide
        // console message before the first stop (row 4.3)
        $m1 = "IP> EXHAUSTED after " wide
        // fragment of the first echo URL as split in the script (L26)
        $u1 = "'icanh' +" wide
    condition:
        // per-build values: all four required
        uint16(0) == 0xFEFF and filesize < 5MB and all of them
}
