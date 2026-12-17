// NiceSmtpBotnet detection rules: Go 32-bit bot that finds SMTP servers, tests tasked
// credentials with one test mail each and can run an operator executable.
// Validated on the one published build (6,967,296 B). String anchors only: the build
// keeps its symbols and configuration in clear Go data (report anchors A1 to A9).

rule NiceSmtpBotnet_family_go_task_modules : family
{
  meta:
    author = "somesota"
    description = "Go bot with the application/tasks and nameserver packages, the task JSON field names and the task log strings"
    date = "2026-12-04"
    version = "1"
    level = "family"
    sample_sha256 = "eac53473269d07de8d2cccc3f742655c99327f7054ae9c5914b95969daba32ae"
    confidence = "medium"
    reference = "NiceSmtpBotnet report, Detection and hunting, anchors A3 A5 A6"
  strings:
    // A3: Go package paths kept in the pclntab, the task and resolver modules
    $p1 = "application/tasks/check" ascii
    $p2 = "application/tasks/find" ascii
    $p3 = "application/nameserver" ascii
    // A5: JSON tag names of the C2 task bodies (resolver URL, sender names, X-Mailer, update URL)
    $j1 = "nsRoute" ascii
    $j2 = "fromNames" ascii
    $j3 = "xmailer" ascii
    $j4 = "fileUrl" ascii
    // A6: log strings of the task loop
    $l1 = "Finding site..." ascii
    $l2 = "Task mode is wait" ascii
    $l3 = "CHECK: %d  result: %v duration: %s err: %v" ascii
  condition:
    // PE up to 16 MB (Go binary is large); all three package paths, then JSON names and log strings together so generic Go text alone cannot match
    uint16(0) == 0x5A4D and filesize < 16MB and all of ($p*) and 3 of ($j*) and 2 of ($l*)
}

rule NiceSmtpBotnet_family_rc4_key_and_mutex : family
{
  meta:
    author = "somesota"
    description = "Fixed RC4 key of the C2 codec together with the single-instance mutex prefix and the probe endpoint"
    date = "2026-12-04"
    version = "1"
    level = "family"
    sample_sha256 = "eac53473269d07de8d2cccc3f742655c99327f7054ae9c5914b95969daba32ae"
    confidence = "medium"
    reference = "NiceSmtpBotnet report, Detection and hunting, anchors A1 A2 A7"
  strings:
    // A1: RC4 key of C2 traffic and update download, 14 bytes
    $k = "SUPER_TEST_KEY" ascii fullword
    // A2: mutex prefix, the full name (prefix plus version) is built at runtime
    $m = "nice_application_" ascii
    // A7: C2 probe endpoint
    $e = "api/test" ascii
  condition:
    // all three: the key alone is a short literal, the combination ties it to the bot's codec
    uint16(0) == 0x5A4D and filesize < 16MB and all of them
}

rule NiceSmtpBotnet_campaign_eac53473269d_build_root_and_c2 : campaign
{
  meta:
    author = "somesota"
    description = "This build: operator build root path in the pclntab with domains from the hardcoded C2 table"
    date = "2026-12-04"
    version = "1"
    level = "campaign"
    sample_sha256 = "eac53473269d07de8d2cccc3f742655c99327f7054ae9c5914b95969daba32ae"
    confidence = "high"
    reference = "NiceSmtpBotnet report, Detection and hunting, anchors A4 A8"
  strings:
    // A4: build root of the operator's workstation, in the pclntab file table
    $root = "C:/Users/Administrator/Desktop/docker/app/" ascii
    // A8: C2 table entries 1, 26 and 50 (hosts stored in clear, no terminators)
    $c1 = "lean.brilliancespontaneous.shop" ascii
    $c2 = "bald.banishchimney.live" ascii
    $c3 = "jaw.conventionaltheorist.live" ascii
  condition:
    // build root plus at least two table entries: narrow to this build, tolerant of a table reorder
    uint16(0) == 0x5A4D and filesize < 16MB and $root and 2 of ($c*)
}

rule NiceSmtpBotnet_behavior_smtp_test_mail : behavior
{
  meta:
    author = "somesota"
    description = "SMTP credential check with a marked test mail: fixed mail headers, task fields and a find task for SMTP servers"
    date = "2026-12-04"
    version = "1"
    level = "behavior"
    sample_sha256 = "eac53473269d07de8d2cccc3f742655c99327f7054ae9c5914b95969daba32ae"
    confidence = "medium"
    reference = "NiceSmtpBotnet report, Detection and hunting, anchors A5 A9"
  strings:
    // A9: fixed test-mail header values, no Message-ID is set
    $h1 = "Content-Description" ascii
    $h2 = "Multipart message" ascii
    $h3 = "Message text" ascii
    // A5: check-task fields (one test mail target, sender names, X-Mailer) and find-task package
    $t1 = "mailTo" ascii
    $t2 = "fromNames" ascii
    $t3 = "xmailer" ascii
    $t4 = "application/tasks/find" ascii
  condition:
    // all mail header values plus the task fields and the find module: SMTP discovery and credential testing together
    uint16(0) == 0x5A4D and filesize < 16MB and all of ($h*) and all of ($t*)
}
