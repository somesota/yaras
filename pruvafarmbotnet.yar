// PruvaFarmBotnet rules (signed .NET single-file browser bot driven by a web panel).
// Source: the PruvaFarmBotnet report, Detection and hunting and the YARA anchors appendix.
// The strings are those of the bundled Pruva assemblies, stored uncompressed in the single-file
// bundle; a compressed bundle would hide them (not covered). One build examined.

rule PruvaFarmBotnet_family_agent_strings : family
{
    meta:
        author = "somesota"
        description = "Pruva browser bot: product strings of the bundled agent assemblies (credential description, install grant, API paths, kick.com scripts)"
        date = "2026-12-03"
        version = "1"
        level = "family"
        sample_sha256 = "a1ee3d64aaae2a8fbe1c015622a7cf0e842a2ac417df341160163bbe0d1dd652"
        confidence = "medium"
        reference = "PruvaFarmBotnet report, Detection and hunting, anchors A1 A2 A3 A4 A5 A6"
    strings:
        // A1 User-Agent prefix, per-build version follows
        $ua = "PruvaDotNet/" wide
        // A2 DPAPI description of the device credential
        $dpapi = "Pruva .NET device credential" wide
        // A3 install grant signing prefix and purpose
        $grant1 = "Pruva installation authorization v1" wide
        $grant2 = "pruva.installation.v1" wide
        // A4 panel API paths
        $api1 = "/api/v1/devices/" wide
        $api2 = "/task-sessions" wide
        $api3 = "/screenshot-jobs/claim" wide
        // A5 page script resource names (UTF-8 metadata and UTF-16 user strings)
        $kick1 = "kick-consent.js" ascii wide
        $kick2 = "kick-quality.js" ascii wide
        $kick3 = "kick-sound.js" ascii wide
        // A6 injected script global
        $glob = "window.__pruvaQuality" ascii wide
    condition:
        // PE with a .NET bundle, size bounded around the 79 MB build; product strings need several independent groups
        uint16(0) == 0x5A4D and filesize < 200MB and
        $ua and $dpapi and 1 of ($grant*) and 2 of ($api*) and 2 of ($kick*) and $glob
}

rule PruvaFarmBotnet_campaign_a1ee3d64aaae_panel_config : campaign
{
    meta:
        author = "somesota"
        description = "Pruva browser bot build with the embedded panel configuration (panel host and installation public key)"
        date = "2026-12-03"
        version = "1"
        level = "campaign"
        sample_sha256 = "a1ee3d64aaae2a8fbe1c015622a7cf0e842a2ac417df341160163bbe0d1dd652"
        confidence = "high"
        reference = "PruvaFarmBotnet report, Indicators table and Recipe R1 decoded values"
    strings:
        // Panel host in the plaintext JSON configuration resource
        $panel = "panel.mkk9991999912.observer" ascii wide
        // Ed25519 installation public key, hex text in the same configuration
        $pub = "00c8d0f8a90cec8a8ed969063c4b5c8aec067a6f1a058f1f7da101400d654c09" ascii wide
        // A1 User-Agent prefix, ties the config to the Pruva agent
        $ua = "PruvaDotNet/" wide
    condition:
        // PE, all three anchors: per-build config plus agent code
        uint16(0) == 0x5A4D and filesize < 200MB and all of them
}

rule PruvaFarmBotnet_behavior_headless_browser_farm : behavior
{
    meta:
        author = "somesota"
        description = "Headless Chrome or Edge launched with loopback remote debugging, autoplay and mute flags, as the Pruva agent builds its command line"
        date = "2026-12-03"
        version = "1"
        level = "behavior"
        sample_sha256 = "a1ee3d64aaae2a8fbe1c015622a7cf0e842a2ac417df341160163bbe0d1dd652"
        confidence = "medium"
        reference = "PruvaFarmBotnet report, Detection and hunting, anchor A7"
    strings:
        // A7 browser flags, separate UTF-16 user strings, contiguous in the build
        $f1 = "--enable-automation" wide
        $f2 = "--remote-debugging-address=127.0.0.1" wide
        $f3 = "--remote-debugging-port=0" wide
        $f4 = "--mute-audio" wide
        $f5 = "--autoplay-policy=no-user-gesture-required" wide
        $f6 = "--headless=new" wide
        // Run key persistence name prefix (A8)
        $run = "PruvaDotNet-" wide
    condition:
        // flags alone fit legitimate automation tools, so require the Run value prefix too
        uint16(0) == 0x5A4D and filesize < 200MB and all of ($f*) and $run
}
