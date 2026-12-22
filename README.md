# UEWorkshopScanner

[![CI](https://github.com/ifBars/UEWorkshopScanner/actions/workflows/ci.yml/badge.svg)](https://github.com/ifBars/UEWorkshopScanner/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

UEWorkshopScanner checks MECCHA CHAMELEON Workshop maps for known malware
behavior before you open them. It began after malicious maps used Blueprint
code to download and run malware.

The scanner runs on your PC. It does not upload maps, contact a remote service,
or run files from a Workshop item.

> [!WARNING]
> UEWorkshopScanner is experimental. An `allow` result means the scan finished
> without matching a known threat. It does not prove a map is safe. Keep Windows
> Security or another antivirus enabled.

## Download and scan a map

Download the `desktop-windows-x64` ZIP from the
[experimental release](https://github.com/ifBars/UEWorkshopScanner/releases/tag/v0.1.0-alpha.5).
This is the recommended version for most players. It includes the desktop app
and the files needed to read compressed Unreal Engine content.

1. Extract the entire ZIP.
2. Start `UEWorkshopScanner.exe`.
3. Read and accept the one-time bundled-binary terms.
4. Drop a Workshop map folder onto the app, or select **Browse for folder**.
5. Select **Scan this map** and follow the recommendation.

Meccha maps are usually here:

```text
<SteamLibrary>\steamapps\workshop\content\4704690\<WorkshopItemId>
```

The bundled Oodle decoder has separate Epic Games terms. The app shows them
during setup and only activates the decoder after you accept them.

## What the result means

| Result | What you should do |
| --- | --- |
| `allow` | The scan completed and found no known malicious behavior. You can continue, with normal caution. |
| `review` | Do not open the map until someone reviews the report. |
| `block` | Do not open the map. Remove it or unsubscribe from it. |
| `incomplete` | The scanner could not inspect everything. Treat the map as blocked. |

The scanner looks for related behavior in the same asset. A normal `BeginPlay`
event or a mention of `PowerShell` alone will not block a map.

It checks for patterns such as automatic Blueprint code that writes files,
PowerShell download chains, encoded commands, hidden scripts or executables,
and disguised executable files.

## Automatic protection for Meccha

The experimental UE4SS integration scans Workshop items before Meccha mounts
them. Clean maps continue loading. Suspicious or incomplete maps remain
blocked. If the game cannot safely cancel its map request, the integration
closes Meccha before the map loads and shows a Windows warning with the report
location.

Download `meccha-mod-windows-x64` from the
[alpha.2 release](https://github.com/ifBars/UEWorkshopScanner/releases/tag/v0.1.0-alpha.2),
then follow its `README-FIRST.txt`. It checks the tested Meccha and UE4SS
versions on first launch. Protection starts automatically after you accept the
bundled-binary terms.

## Limits

UEWorkshopScanner does not run maps, scripts, or executables. It does not start
Unreal Engine or `UnrealPak.exe`, and it does not replace antivirus software.

It currently reads UE5 IoStore content (`.utoc` with `.ucas`) and loose files
beside it. It does not support legacy `.pak` files, and it cannot read encrypted
content.

## Command line

The desktop app is simpler, but the included CLI can scan a map folder too.

```powershell
.\ue-workshop-scanner.exe --licenses
.\ue-workshop-scanner.exe --accept-eula
.\ue-workshop-scanner.exe "D:\SteamLibrary\steamapps\workshop\content\4704690\1234567890" `
  --game meccha-chameleon `
  --summary
```

Use `--output .\scan-result.txt` to save the summary. JSON is the default
format for launchers and other tools. Exit codes are `0` for allow, `2` for
review, `3` for block, and `4` for incomplete scans or errors.

## Help and support

To request another game's support, open a
[game-support request](https://github.com/ifBars/UEWorkshopScanner/issues/new?template=game-support.yml).
Do not attach private maps, proprietary game files, decryption keys, or malware.

Report scanner security problems through
[GitHub Security Advisories](https://github.com/ifBars/UEWorkshopScanner/security/advisories/new).

## Developers

<details>
<summary>Build from source and contribute</summary>

Install Rust 1.88 or newer, then run:

```powershell
git clone https://github.com/ifBars/UEWorkshopScanner.git
cd UEWorkshopScanner
cargo build --locked --release
cargo fmt --check
cargo test --workspace --locked
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo +1.88.0 check --workspace --locked --all-targets
```

Source builds do not include or download Oodle. Provide an authorized decoder
and its SHA-256 digest when you scan compressed content:

```powershell
.\target\release\ue-workshop-scanner.exe "D:\path\to\WorkshopItem" `
  --oodle-path "D:\path\to\oo2core_9_win64.dll" `
  --oodle-sha256 "<sha256>" `
  --game meccha-chameleon `
  --summary
```

If a dependency change affects the license texts, regenerate
`THIRD_PARTY_LICENSES.txt`:

```powershell
cargo install --locked --features cli cargo-about
.\scripts\generate-third-party-licenses.ps1
```

New blocking rules need inert positive and benign negative tests, plus a
documented behavior chain. Do not commit malware, private Workshop maps,
proprietary Unreal assets, Oodle binaries, or decryption keys.

Read [CONTRIBUTING.md](CONTRIBUTING.md), the
[architecture](docs/architecture.md), and the
[threat model](docs/threat-model.md) before changing parser or detection code.

</details>

## Research, security, and license

Research on the Meccha malware incident:

- [2-Click Remote Code Execution in Meccha Chameleon](https://khaelkugler.com/blogs/meccha_chameleon.html)
- [Workshop map for MECCHA CHAMELEON is a malware dropper](https://medium.com/@FeintBE/workshop-map-for-meccha-chameleon-is-a-malware-dropper-full-breakdown-d1ac29565265)
- [The Meccha Chameleon Malware Incident](https://www.youtube.com/watch?v=RB9MrJ2fNqE)

The source code uses the [MIT License](LICENSE). Binary releases that include
Epic Games Licensed Technology also use [BINARY-EULA.txt](BINARY-EULA.txt) and
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt). UEWorkshopScanner is
independent of Epic Games, Valve, and the MECCHA CHAMELEON developers.
