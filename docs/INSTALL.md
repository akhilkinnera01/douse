# Installing Douse

Douse is a single static binary. From v1.2.0 on, each [GitHub release](https://github.com/akhilkinnera01/douse/releases) carries:

- the archives: `douse_<version>_linux_amd64.tar.gz`, `douse_<version>_linux_arm64.tar.gz`, `douse_<version>_darwin_amd64.tar.gz`, `douse_<version>_darwin_arm64.tar.gz` and `douse_<version>_windows_amd64.zip`;
- the install scripts: `install.sh` for Linux and macOS, and `install.ps1` for Windows;
- `checksums.txt`, which lists the SHA-256 of every archive and of both install scripts.

An install script downloads the archive for your system, checks it against `checksums.txt`, and puts `douse` in a directory you own, so it never needs root or administrator rights. You can also install the verified release binaries through [npm (`@akhilkinnera/douse`)](#npm-node-18).

- [npm (Node 18+)](#npm-node-18)
- [Linux and macOS](#linux-and-macos)
- [Windows](#windows)
- [Check the signature on `checksums.txt`](#check-the-signature-on-checksumstxt)
- [Install from the archive by hand](#install-from-the-archive-by-hand)
- [Mirrors](#mirrors)
- [Troubleshooting](#troubleshooting)
- [Other package managers (planned)](#other-package-managers-planned)
- [How the install scripts are tested](#how-the-install-scripts-are-tested)

## npm (Node 18+)

`@akhilkinnera/douse` bundles the verified GoReleaser binaries directly from the GitHub release workflow (zero install scripts, published with npm SLSA provenance) and verifies the binary's SHA-256 digest before every run:

```bash
npm install --global @akhilkinnera/douse@1.2.2
douse version
```

For Linux (`amd64` / `arm64`), macOS (`amd64` / `arm64`), and Windows (`amd64`).

## Linux and macOS

### Install

Download `install.sh` and `checksums.txt` from the release, and run the script only if its checksum matches:

```bash
VERSION=1.2.2
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/install.sh"
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt"
grep ' install.sh$' checksums.txt | sha256sum -c - && sh install.sh --version "v${VERSION}"
```

On macOS, check the script with `shasum -a 256 -c -` in place of `sha256sum -c -`:

```bash
grep ' install.sh$' checksums.txt | shasum -a 256 -c - && sh install.sh --version "v${VERSION}"
```

Keep the check and `sh install.sh` on one line. The `&&` runs the script only when the check passes, even when you paste all the lines at once.

The script then:

1. Picks the archive for your system: `linux` or `darwin`, `amd64` or `arm64`. A shell that runs under Rosetta 2 on Apple silicon gets the `arm64` build.
2. Downloads `checksums.txt` for the release and, when `cosign` v3 or later is installed, checks its signature (see [below](#check-the-signature-on-checksumstxt)).
3. Downloads the archive and compares its SHA-256 with `checksums.txt`. A mismatch, a missing entry, or no SHA-256 tool at all stops it before anything is installed.
4. Copies `douse` into the install directory under a temporary name, runs it to check that it starts and reports the release you asked for, and only then renames it to `douse`. The rename replaces an older `douse` in one step.
5. Tells you whether the install directory is on your `PATH`, and if it is not, what to add.

It needs `curl` or `wget`, `tar` with gzip, and `sha256sum`, `shasum` or `openssl`. It downloads over https only (plain http is accepted only from `127.0.0.1`, `[::1]` and `localhost`, for local mirrors and tests). It never needs root, and it never edits your shell startup files.

### Options

| Option | What it does |
| --- | --- |
| `--version VERSION` | Installs this release, such as `v1.2.2`. Without it, the script asks the GitHub API for the latest release. |
| `--dir DIR` | Installs into `DIR` instead of `~/.local/bin`. |
| `--uninstall` | Removes `douse` from the install directory. |
| `--verify-signature` | Requires a valid cosign signature on `checksums.txt`: a missing signature, or a `cosign` that is missing or older than v3, is an error. |
| `--no-verify-signature` | Skips the signature check even when `cosign` is installed. |
| `--base-url URL` | Downloads the release from a [mirror](#mirrors) instead of GitHub. |
| `--api-url URL` | Looks up the latest release at this URL instead of the GitHub API. |
| `-h`, `--help` | Prints the options. |

### Put the install directory on PATH

The default install directory is `~/.local/bin`. Some Linux distributions already add it to `PATH` at login once it exists (Ubuntu's default `~/.profile` does). macOS does not. When the directory is not on your `PATH`, `install.sh` prints the line to add and the startup file it belongs in:

| Shell | Startup file |
| --- | --- |
| zsh (the macOS default) | `~/.zshrc` |
| bash on Linux | `~/.bashrc` |
| bash on macOS | `~/.bash_profile` |
| any other shell except fish | `~/.profile` |

The line is the same for all of them. For example, with zsh:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc
```

In fish, run this once instead:

```fish
fish_add_path "$HOME/.local/bin"
```

Then open a new terminal and check that it finds Douse:

```bash
douse version
```

If you install with `--dir`, put that directory in the line instead. If another `douse` comes earlier on your `PATH`, for example `/usr/local/bin/douse` from a manual install, `install.sh` warns that the `douse` command still runs that copy.

### Upgrade

Run the same commands with the new version in `VERSION`, or run `sh install.sh` without `--version` to install the latest release. The new release is checked the same way, and the new binary is renamed over the old one: a `douse` that is already running, such as `douse start`, keeps running the old version until you restart it, and the next `douse` command runs the new one. The script reports the change, for example `Updated douse from v1.2.0 to v1.2.2 at /home/you/.local/bin/douse.`

### Uninstall

```bash
sh install.sh --uninstall
```

Pass the same `--dir` if you installed somewhere else. Deleting `~/.local/bin/douse` yourself does the same. Douse keeps its audit log, approvals and cache in `~/.douse` (or `~/.capgate` after an upgrade from capgate), and the uninstall leaves that data in place: delete it yourself if you no longer need it. Remove the `PATH` line from your startup file if you added it only for Douse.

## Windows

### Install

In PowerShell (Windows PowerShell 5.1 or PowerShell 7), download `install.ps1` and `checksums.txt` from the release, and run the script only if its checksum matches:

```powershell
$Version = "1.2.2"
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/install.ps1" -OutFile install.ps1 -UseBasicParsing
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/checksums.txt" -OutFile checksums.txt -UseBasicParsing
$Hash = (Get-FileHash -Algorithm SHA256 install.ps1).Hash.ToLower()
if (Select-String -Path checksums.txt -Pattern "^$Hash  install\.ps1$" -Quiet) {
    powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Version "v$Version" -AddToPath
} else { Write-Error "install.ps1 does not match checksums.txt, so it was not run" }
```

`-ExecutionPolicy Bypass` applies to that one run of the script and changes no setting. Run `install.ps1` as a saved file, as above. Do not pipe it into `Invoke-Expression` (`irm ... | iex`): the script ends with `exit`, which would close your PowerShell window.

The script works like `install.sh`: it downloads `checksums.txt`, checks its signature when `cosign` v3 or later is installed, downloads `douse_<version>_windows_amd64.zip`, compares its SHA-256 with `checksums.txt`, runs the new `douse.exe` to check it, and only then moves it into place. On Windows on Arm it installs the x64 build, which Windows 11 runs under emulation, and says so.

### Options

| Parameter | What it does |
| --- | --- |
| `-Version VERSION` | Installs this release, such as `v1.2.2`. Without it, the script asks the GitHub API for the latest release. |
| `-Dir DIR` | Installs into `DIR` instead of `%LOCALAPPDATA%\Programs\douse\bin`. |
| `-AddToPath` | Adds the install directory to the front of your user `PATH` if it is not on `PATH` yet. |
| `-Uninstall` | Removes `douse.exe`. An install directory left empty is deleted and taken off your user `PATH`. |
| `-VerifySignature` | Requires a valid cosign signature on `checksums.txt`: a missing signature, or a `cosign` that is missing or older than v3, is an error. |
| `-NoVerifySignature` | Skips the signature check even when `cosign` is installed. |
| `-BaseUrl URL` | Downloads the release from a [mirror](#mirrors) instead of GitHub. |
| `-ApiUrl URL` | Looks up the latest release at this URL instead of the GitHub API. |

### PATH on Windows

With `-AddToPath`, the script adds the install directory to the front of your user `PATH` (the `Path` value under `HKEY_CURRENT_USER\Environment`). It keeps the value's type, normally `REG_EXPAND_SZ`, so entries such as `%USERPROFILE%\.dotnet\tools` keep working, and it tells Windows that the environment changed. Terminals that you open afterwards find `douse`. Terminals that were already open, including the one you ran the script from, keep their old `PATH`, so open a new one and check:

```powershell
douse version
```

If a new tab in an already open Windows Terminal does not find `douse`, close every Windows Terminal window and start it again.

Without `-AddToPath`, the script leaves your `PATH` alone and tells you how to add the directory: run the script again with `-AddToPath`, or add it under Settings > System > About > Advanced system settings > Environment Variables.

### Upgrade

Run the same commands with the new version in `$Version`, or run the script without `-Version` to install the latest release. Windows does not let anyone replace the file of a running program, so when `douse.exe` is running, the script renames the running copy to `douse.old-<time>.exe` and moves the new `douse.exe` in. The old copy is deleted by the next install or uninstall. A running `douse start` keeps running the old version until you restart it.

### Uninstall

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

Stop Douse first if it is running: Windows cannot delete a program that is running. The script removes `douse.exe`, and if nothing else is in the install directory, it deletes the directory and takes it off your user `PATH`. Pass the same `-Dir` if you installed somewhere else. Your audit log, approvals and cache stay in `%USERPROFILE%\.douse`: delete them yourself if you no longer need them.

## Check the signature on `checksums.txt`

Checking a script against `checksums.txt` shows that it is, byte for byte, the script published with that release, and the scripts check the archive in the same way. To also check that `checksums.txt` itself came from Douse's release workflow, check its keyless cosign signature with [cosign](https://github.com/sigstore/cosign) v3 before you run the script. A signed release carries the signature as `checksums.txt.sigstore.json`:

```bash
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt.sigstore.json"
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity "https://github.com/akhilkinnera01/douse/.github/workflows/release.yml@refs/tags/v${VERSION}" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

In PowerShell, download the bundle with `Invoke-WebRequest` as above, and run the same `cosign verify-blob` command with `v$Version` in the certificate identity.

When `cosign` is on your `PATH`, the install scripts run the same check on the `checksums.txt` they download, and stop if it fails. If the release has no signature, or the `cosign` on your `PATH` is older than v3 (older versions do not read the signature format that cosign v3 writes by default), they say so and rely on the SHA-256 checks. `--verify-signature` (`-VerifySignature`) makes a missing signature, or a missing or older `cosign`, an error, and `--no-verify-signature` (`-NoVerifySignature`) skips the check.

The release workflow also records GitHub build provenance attestations for the archives and `checksums.txt`. With the GitHub CLI, `gh attestation verify checksums.txt --repo akhilkinnera01/douse` checks it.

## Install from the archive by hand

Without the scripts, check the archive against `checksums.txt` yourself, and put the binary in a directory on your `PATH`.

On Linux (on macOS, use a `darwin` archive and `shasum -a 256 -c -`):

```bash
VERSION=1.2.2
ARCHIVE="douse_${VERSION}_linux_amd64.tar.gz" # or douse_${VERSION}_linux_arm64.tar.gz
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/${ARCHIVE}"
curl -fsSLO "https://github.com/akhilkinnera01/douse/releases/download/v${VERSION}/checksums.txt"
grep " ${ARCHIVE}\$" checksums.txt | sha256sum -c - && tar -xzf "$ARCHIVE" douse && mkdir -p ~/.local/bin && mv douse ~/.local/bin/
```

Then [put `~/.local/bin` on your `PATH`](#put-the-install-directory-on-path).

On Windows:

```powershell
$Version = "1.2.2"
$Archive = "douse_${Version}_windows_amd64.zip"
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/$Archive" -OutFile $Archive -UseBasicParsing
Invoke-WebRequest "https://github.com/akhilkinnera01/douse/releases/download/v$Version/checksums.txt" -OutFile checksums.txt -UseBasicParsing
$Hash = (Get-FileHash -Algorithm SHA256 $Archive).Hash.ToLower()
if (Select-String -Path checksums.txt -Pattern "^$Hash  $([regex]::Escape($Archive))$" -Quiet) {
    Expand-Archive -Path $Archive -DestinationPath douse-extract -Force
    New-Item -ItemType Directory -Force -Path "$env:LOCALAPPDATA\Programs\douse\bin" | Out-Null
    Copy-Item douse-extract\douse.exe "$env:LOCALAPPDATA\Programs\douse\bin\douse.exe" -Force
} else { Write-Error "$Archive does not match checksums.txt, so it was not installed" }
```

Then add `%LOCALAPPDATA%\Programs\douse\bin` to your user `PATH` under Settings > System > About > Advanced system settings > Environment Variables, and open a new terminal.

## Mirrors

`--base-url` (`-BaseUrl`) downloads from a mirror laid out like GitHub's release downloads: `<URL>/v1.2.2/checksums.txt`, `<URL>/v1.2.2/douse_1.2.2_linux_amd64.tar.gz`, and so on. Name the release with `--version` (`-Version`), or point `--api-url` (`-ApiUrl`) at a JSON document whose `tag_name` field holds the latest tag. Mirror URLs must use https, except on `127.0.0.1`, `[::1]` and `localhost`.

The signature check still requires Douse's release workflow as the signer, so a mirror cannot swap in its own `checksums.txt` when the check runs. With a mirror that you do not control, pass `--verify-signature` (`-VerifySignature`), so that a mirror without the signature fails instead of falling back to the SHA-256 checks alone.

## Troubleshooting

- **`could not look up the latest release`**: GitHub allows 60 unauthenticated API requests an hour from one IP address. Name the release with `--version` (`-Version`), which skips the lookup.
- **`the downloaded douse does not run here`**: the install directory may be on a filesystem mounted `noexec`. Choose another directory with `--dir`.
- **`you cannot write to DIR`**: choose a directory that you own with `--dir` (`-Dir`). The scripts never use `sudo`.
- **`checksum mismatch`**: the download was damaged or changed on the way, and nothing was installed. Try again. If it keeps happening with GitHub's own downloads, report it as described in [SECURITY.md](../SECURITY.md).
- **You ran `install.sh` as root**: the default directory is then root's own `~/.local/bin`, and the script says so. To install for every user, run it as root with `--dir /usr/local/bin`.
- **macOS refuses to open `douse`**: files downloaded with `curl`, as above, are not quarantined, so macOS runs `douse` without asking. An archive downloaded with a browser may be quarantined; `xattr -d com.apple.quarantine douse` clears the flag on the extracted binary.
- **Windows: `running scripts is disabled on this system`**: use the command above, which passes `-ExecutionPolicy Bypass` for that one run. When an organization sets the execution policy through Group Policy, `-ExecutionPolicy Bypass` does not override it; [install from the archive by hand](#install-from-the-archive-by-hand) instead.
- **Windows PowerShell 5.1: `Could not create SSL/TLS secure channel`**: older Windows PowerShell may offer only TLS 1.0, which GitHub refuses. Run `[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12` in that window first. `install.ps1` does this itself for its own downloads.

## Other package managers (planned)

npm (`@akhilkinnera/douse`) is published; see [npm (Node 18+)](#npm-node-18) above. Homebrew and WinGet packages are planned but not published yet, so there is no `brew` or `winget` command to run yet. This page and the README will list each command once it has installed a published release.

`.goreleaser.yaml` already describes both. Every release build writes a Homebrew cask to `dist/homebrew/Casks/douse.rb` and WinGet manifests to `dist/winget/manifests/a/AkhilKinnera/Douse/<version>/`, but `skip_upload` keeps them from being published. Publishing them takes:

- **Homebrew:** a tap repository, `akhilkinnera01/homebrew-tap`; a `HOMEBREW_TAP_GITHUB_TOKEN` secret with write access to it, passed to the GoReleaser step in `.github/workflows/release.yml`; and `skip_upload` removed from `homebrew_casks`.
- **WinGet:** a fork of `microsoft/winget-pkgs` at `akhilkinnera01/winget-pkgs`; a `WINGET_GITHUB_TOKEN` secret that can push to the fork and open pull requests on `microsoft/winget-pkgs`, passed to the GoReleaser step; and `skip_upload` removed from `winget`. Each release then opens a pull request on `microsoft/winget-pkgs`, and the package is available once that pull request passes Microsoft's checks and review.

## How the install scripts are tested

`go test ./scripts/install` runs both scripts offline against a release server that the test starts, with small stand-in `douse` binaries in real archives and a real `checksums.txt`. It covers installs, upgrades while Douse is running, uninstalls, checksum mismatches, missing tools, signature checks with a stand-in `cosign`, the `PATH` advice for each shell, and bad arguments. `install.sh` runs under each of `sh`, `dash` and `bash` that is installed. The `install.ps1` tests run on Windows, under Windows PowerShell 5.1 and PowerShell 7.

The `installer` job in `.github/workflows/release-validation.yml` runs those tests on Ubuntu, macOS and Windows runners, and then follows this page against the snapshot release, served from a local web server: it checks the script against `checksums.txt`, installs Douse, and opens a new terminal that must find `douse` on `PATH` and run `douse version`. In that terminal it runs one protected install, `douse run -- npm install semver@7.7.2` with scripts ignored, from the public npm registry. It then upgrades to a newer build while `douse start` is running, and uninstalls. [CI_RECIPES.md](CI_RECIPES.md#install-script-tests) shows how to run it locally.
