<#
.SYNOPSIS
Installs, upgrades or removes douse from a published GitHub release on Windows.

.DESCRIPTION
Verify this script before you run it: every release lists it in checksums.txt,
and docs/INSTALL.md shows the commands.

The script downloads the release's Windows archive and checksums.txt, checks
the archive's SHA-256 against checksums.txt (and the cosign signature on
checksums.txt when cosign v3 or later is installed), and only then puts
douse.exe in place. Running it again with a newer -Version (or none) upgrades
douse in place, also while douse is running. It never needs administrator
rights, and it changes your user PATH only when you pass -AddToPath.

It works in Windows PowerShell 5.1 and in PowerShell 7.

.PARAMETER Version
Release to install, such as v1.2.0. Defaults to the latest release.

.PARAMETER Dir
Install directory. Defaults to %LOCALAPPDATA%\Programs\douse\bin.

.PARAMETER AddToPath
Add the install directory to your user PATH if it is not on PATH yet.

.PARAMETER Uninstall
Remove douse.exe from the install directory. An install directory left empty
is deleted and taken off your user PATH. Your douse data stays.

.PARAMETER VerifySignature
Require a valid cosign signature on checksums.txt.

.PARAMETER NoVerifySignature
Skip the cosign check even when cosign is installed.

.PARAMETER BaseUrl
Download releases from this mirror instead of GitHub.

.PARAMETER ApiUrl
Look up the latest release at this URL instead of the GitHub API.

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -AddToPath

.EXAMPLE
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
#>
[CmdletBinding()]
param(
    [string]$Version = 'latest',
    [string]$Dir,
    [switch]$AddToPath,
    [switch]$Uninstall,
    [switch]$VerifySignature,
    [switch]$NoVerifySignature,
    [string]$BaseUrl = 'https://github.com/akhilkinnera01/douse/releases/download',
    [string]$ApiUrl = 'https://api.github.com/repos/akhilkinnera01/douse/releases/latest'
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Repo = 'akhilkinnera01/douse'
$SignerPrefix = "https://github.com/$Repo/.github/workflows/release.yml@refs/tags/"
$SignerIssuer = 'https://token.actions.githubusercontent.com'
$script:Tag = $null

function Fail([string]$Message) {
    throw $Message
}

# Test-Tag accepts release tags such as v1.2.0 and v1.3.0-rc.1. The tag ends
# up in URLs and file names, so nothing else gets through.
function Test-Tag([string]$Value) {
    return $Value -cmatch '\Av(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?\z'
}

# Assert-Url refuses plain http except on the loopback interface, which the
# offline tests and local mirrors use.
function Assert-Url([string]$Name, [string]$Value) {
    $uri = $null
    if (-not [Uri]::TryCreate($Value, [UriKind]::Absolute, [ref]$uri)) {
        Fail "$Name is not an absolute URL: $Value"
    }
    if ($uri.Scheme -eq 'https') {
        return
    }
    if ($uri.Scheme -eq 'http' -and $uri.IsLoopback -and -not $uri.UserInfo) {
        return
    }
    Fail "$Name must start with https:// (plain http is accepted only for 127.0.0.1, [::1] and localhost): $Value"
}

function Get-File([string]$Url, [string]$OutFile) {
    Invoke-WebRequest -Uri $Url -OutFile $OutFile -UseBasicParsing
}

# ConvertTo-Argument quotes one argument for the Windows command line, so a
# path with spaces reaches the program as a single argument.
function ConvertTo-Argument([string]$Value) {
    if ($Value -and $Value -notmatch '[\s"]') {
        return $Value
    }
    $escaped = $Value -replace '(\\*)"', '$1$1\"' -replace '(\\+)\z', '$1$1'
    return '"' + $escaped + '"'
}

# Invoke-Native runs a program and captures its output. It avoids the native
# command handling that differs between Windows PowerShell 5.1 and
# PowerShell 7, where output on stderr can stop the script.
function Invoke-Native([string]$FilePath, [string[]]$Arguments) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $FilePath
    $info.Arguments = (@($Arguments | ForEach-Object { ConvertTo-Argument $_ }) -join ' ')
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $info.CreateNoWindow = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    return [pscustomobject]@{
        ExitCode = $process.ExitCode
        Output   = $stdout.Result
        Error    = $stderr.Result
    }
}

function New-WorkDirectory {
    $path = Join-Path ([IO.Path]::GetTempPath()) ('douse-install-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $path | Out-Null
    return $path
}

function Get-Arch {
    $arch = $env:PROCESSOR_ARCHITECTURE
    # A 32-bit PowerShell on 64-bit Windows reports x86; the real machine
    # architecture is in PROCESSOR_ARCHITEW6432.
    if ($env:PROCESSOR_ARCHITEW6432) {
        $arch = $env:PROCESSOR_ARCHITEW6432
    }
    switch ($arch) {
        'AMD64' { return 'amd64' }
        'ARM64' {
            # Windows 11 on Arm runs x64 programs under emulation. The binary
            # check before the install tells if this machine cannot.
            Write-Host 'douse publishes no Windows build for Arm yet, so this installs the x64 build, which Windows 11 on Arm runs under emulation.'
            return 'amd64'
        }
        default { Fail "douse publishes no Windows build for $arch; build it from source with Go (see docs/INSTALL.md)" }
    }
}

function Get-DefaultDir {
    if (-not $env:LOCALAPPDATA) {
        Fail 'LOCALAPPDATA is not set; choose an install directory with -Dir'
    }
    return Join-Path $env:LOCALAPPDATA 'Programs\douse\bin'
}

function Resolve-Latest {
    try {
        $release = Invoke-RestMethod -Uri $ApiUrl -UseBasicParsing -Headers @{ Accept = 'application/vnd.github+json' }
    }
    catch {
        Fail "could not look up the latest release at $ApiUrl ($($_.Exception.Message)). GitHub allows 60 unauthenticated API requests an hour; name the release with -Version to skip the lookup"
    }
    $property = $null
    if ($null -ne $release) {
        $property = $release.PSObject.Properties['tag_name']
    }
    if ($null -eq $property -or -not $property.Value) {
        Fail "the response from $ApiUrl names no release tag"
    }
    $latest = [string]$property.Value
    if (-not (Test-Tag $latest)) {
        Fail "the latest release has a tag that is not a douse version: $latest"
    }
    return $latest
}

# Get-CosignVersion returns the version that cosign reports, such as v3.1.5,
# or nothing when it reports none.
function Get-CosignVersion([string]$Path) {
    $result = Invoke-Native $Path @('version')
    if ($result.Output -match '(?m)^GitVersion:[ \t]*(v?[0-9][0-9.]*)') {
        return $Matches[1]
    }
    return $null
}

function Confirm-Signature([string]$ReleaseUrl, [string]$ChecksumFile, [string]$Work) {
    if ($NoVerifySignature) {
        return
    }
    $cosign = Get-Command cosign -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $cosign) {
        if ($VerifySignature) {
            Fail '-VerifySignature needs cosign v3 on your PATH: https://docs.sigstore.dev/cosign/system_config/installation/'
        }
        Write-Host 'cosign is not installed, so the signature on checksums.txt was not checked (see docs/INSTALL.md).'
        return
    }
    # Releases are signed with cosign v3, and older cosign releases do not read
    # its signature bundles by default. A cosign that reports no version still
    # gets to check the signature.
    $cosignVersion = Get-CosignVersion $cosign.Path
    $cosignMajor = 0
    if ($cosignVersion -and [int]::TryParse($cosignVersion.TrimStart('v').Split('.')[0], [ref]$cosignMajor) -and $cosignMajor -lt 3) {
        if ($VerifySignature) {
            Fail "-VerifySignature needs cosign v3 on your PATH, but this cosign is ${cosignVersion}: https://docs.sigstore.dev/cosign/system_config/installation/"
        }
        Write-Warning "this cosign is $cosignVersion, and checking the signature on checksums.txt needs v3 or later, so only the SHA-256 checksums were checked"
        return
    }
    $bundle = Join-Path $Work 'checksums.txt.sigstore.json'
    try {
        Get-File "$ReleaseUrl/checksums.txt.sigstore.json" $bundle
    }
    catch {
        if ($VerifySignature) {
            Fail "could not download checksums.txt.sigstore.json for $script:Tag, so its signature cannot be checked"
        }
        Write-Warning "$script:Tag has no checksums.txt.sigstore.json, so only the SHA-256 checksums were checked"
        return
    }
    $result = Invoke-Native $cosign.Path @(
        'verify-blob',
        '--bundle', $bundle,
        '--certificate-identity', "$SignerPrefix$script:Tag",
        '--certificate-oidc-issuer', $SignerIssuer,
        $ChecksumFile
    )
    if ($result.ExitCode -ne 0) {
        [Console]::Error.Write($result.Output + $result.Error)
        Fail "cosign could not verify that checksums.txt for $script:Tag was signed by the douse release workflow. Nothing was installed"
    }
    Write-Host 'Verified the cosign signature on checksums.txt.'
}

# Get-Sha256Hex hashes a file through .NET directly instead of Get-FileHash so
# Windows PowerShell 5.1 does not depend on module auto-loading when launched
# from PowerShell 7 with an inherited PSModulePath.
function Get-Sha256Hex([string]$File) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $stream = [System.IO.File]::OpenRead($File)
        try {
            $hash = $sha.ComputeHash($stream)
        }
        finally {
            $stream.Dispose()
        }
    }
    finally {
        $sha.Dispose()
    }
    return ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
}

function Confirm-Checksum([string]$ChecksumFile, [string]$File, [string]$Name) {
    $entries = @(Get-Content -LiteralPath $ChecksumFile | ForEach-Object {
            $fields = @($_.Trim() -split '\s+')
            if ($fields.Count -eq 2 -and $fields[1] -ceq $Name) {
                $fields[0]
            }
        })
    if ($entries.Count -ne 1 -or $entries[0] -cnotmatch '\A[0-9a-f]{64}\z') {
        Fail "checksums.txt for $script:Tag has no single SHA-256 entry for $Name"
    }
    $expected = $entries[0]
    $actual = Get-Sha256Hex $File
    if ($actual -ne $expected) {
        Fail "checksum mismatch for ${Name}: checksums.txt lists $expected but the download hashes to $actual. Nothing was installed"
    }
    Write-Host "Verified $Name against checksums.txt (SHA-256)."
}

function Get-InstalledVersion([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $null
    }
    try {
        $result = Invoke-Native $Path @('version')
    }
    catch {
        return $null
    }
    $first = @($result.Output -split "`r?`n")[0]
    if ($result.ExitCode -eq 0 -and $first -cmatch '\Adouse (\S+)') {
        return $Matches[1]
    }
    return $null
}

function Test-Binary([string]$Path) {
    try {
        $result = Invoke-Native $Path @('version')
    }
    catch {
        Fail "the downloaded douse.exe does not run here: $($_.Exception.Message)"
    }
    $first = @($result.Output -split "`r?`n")[0]
    if ($result.ExitCode -ne 0) {
        Fail "the downloaded douse.exe does not run here (exit code $($result.ExitCode)): $first $($result.Error.Trim())"
    }
    $expected = "douse $script:Tag"
    if ($first -cne $expected -and -not $first.StartsWith("$expected ", [StringComparison]::Ordinal)) {
        Fail "the downloaded binary reports `"$first`" instead of `"$expected`". Nothing was installed"
    }
}

# Remove-StaleCopies deletes copies that an earlier run left behind: a previous
# douse.exe that was still running during an upgrade, or a staged download.
function Remove-StaleCopies([string]$Directory) {
    foreach ($pattern in @('douse.old-*.exe', 'douse.staged-*.exe')) {
        Get-ChildItem -LiteralPath $Directory -Filter $pattern -File -ErrorAction SilentlyContinue | ForEach-Object {
            Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue
        }
    }
}

function Move-IntoPlace([string]$Staged, [string]$Target) {
    if (-not (Test-Path -LiteralPath $Target)) {
        [IO.File]::Move($Staged, $Target)
        return
    }
    # Windows does not let anyone replace or delete the file of a running
    # program, but it can be renamed. Moving the old copy aside first lets an
    # upgrade work while douse is running, and the old copy goes back if the
    # new one cannot move in.
    $old = Join-Path (Split-Path -Parent $Target) ('douse.old-{0}.exe' -f [DateTime]::UtcNow.ToString('yyyyMMddHHmmssfff'))
    [IO.File]::Move($Target, $old)
    try {
        [IO.File]::Move($Staged, $Target)
    }
    catch {
        [IO.File]::Move($old, $Target)
        throw
    }
    try {
        [IO.File]::Delete($old)
    }
    catch {
        Write-Host "The previous douse.exe is still running, so it stays as $old until the next install or uninstall removes it."
    }
}

# ConvertTo-PathEntry expands one PATH entry the way Windows reads it, without
# quotes or a trailing backslash, so two spellings of a directory compare
# equal.
function ConvertTo-PathEntry([string]$Entry) {
    return [Environment]::ExpandEnvironmentVariables($Entry).Trim().Trim('"').TrimEnd('\')
}

function Test-SamePath([string]$Left, [string]$Right) {
    return [string]::Equals((ConvertTo-PathEntry $Left), (ConvertTo-PathEntry $Right), [StringComparison]::OrdinalIgnoreCase)
}

function Test-PathListed([string]$Directory, [string]$PathValue) {
    foreach ($entry in @($PathValue -split ';')) {
        if ($entry -and (Test-SamePath $entry $Directory)) {
            return $true
        }
    }
    return $false
}

# Get-NewSessionPath returns the PATH that a newly started terminal gets: the
# machine PATH followed by the user PATH, as stored in the registry.
function Get-NewSessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    return (@($machine, $user) | Where-Object { $_ }) -join ';'
}

function Open-UserEnvironment {
    $key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true)
    if ($null -eq $key) {
        $key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
    }
    return $key
}

# Update-UserPath adds Directory to the front of the user Path, or removes it.
# It writes through the registry so the value keeps its kind, normally
# REG_EXPAND_SZ: [Environment]::SetEnvironmentVariable would store REG_SZ, and
# entries such as %USERPROFILE%\.dotnet\tools would stop expanding. It returns
# whether the Path changed.
function Update-UserPath([string]$Directory, [bool]$Add) {
    $key = Open-UserEnvironment
    try {
        $current = [string]$key.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        if ($null -ne $key.GetValue('Path')) {
            $kind = $key.GetValueKind('Path')
        }
        if ($kind -ne [Microsoft.Win32.RegistryValueKind]::ExpandString -and $kind -ne [Microsoft.Win32.RegistryValueKind]::String) {
            Fail "your user Path is stored as $kind, not as text, so it was left unchanged"
        }
        $listed = Test-PathListed $Directory $current
        if ($Add -eq $listed) {
            return $false
        }
        if ($Add -and $current) {
            $updated = "$Directory;$current"
        }
        elseif ($Add) {
            $updated = $Directory
        }
        else {
            $updated = @(@($current -split ';') | Where-Object { -not ($_ -and (Test-SamePath $_ $Directory)) }) -join ';'
        }
        $key.SetValue('Path', $updated, $kind)
    }
    finally {
        $key.Close()
    }
    # Setting a user variable through .NET broadcasts WM_SETTINGCHANGE, which
    # tells Explorer, and the terminals it starts from then on, to reload the
    # environment. The temporary variable is removed straight away.
    [Environment]::SetEnvironmentVariable('DOUSE_INSTALL_REFRESH', '1', 'User')
    [Environment]::SetEnvironmentVariable('DOUSE_INSTALL_REFRESH', $null, 'User')
    return $true
}

function Find-FirstDouse([string]$PathValue) {
    foreach ($entry in @($PathValue -split ';')) {
        $directory = ConvertTo-PathEntry $entry
        if (-not $directory) {
            continue
        }
        foreach ($name in @('douse.exe', 'douse.cmd', 'douse.bat')) {
            # A PATH entry with characters that cannot be in a file name
            # holds no douse; skip it.
            try {
                $candidate = [IO.Path]::Combine($directory, $name)
            }
            catch {
                continue
            }
            if ([IO.File]::Exists($candidate)) {
                return $candidate
            }
        }
    }
    return $null
}

function Write-PathStatus([string]$Directory, [string]$Target) {
    $sessionPath = Get-NewSessionPath
    if (-not (Test-PathListed $Directory $sessionPath)) {
        if ($AddToPath) {
            if (Update-UserPath $Directory $true) {
                Write-Host "Added $Directory to your user PATH."
            }
            $sessionPath = Get-NewSessionPath
        }
    }
    if (-not (Test-PathListed $Directory $env:Path)) {
        if (Test-PathListed $Directory $sessionPath) {
            $env:Path = "$Directory;$env:Path"
        }
    }
    if (-not (Test-PathListed $Directory $sessionPath)) {
        Write-Host ''
        Write-Host "$Directory is not on your PATH yet. To add it for your user, run this script again with -AddToPath,"
        Write-Host 'or add it under Settings > System > About > Advanced system settings > Environment Variables.'
        Write-Host 'Then open a new terminal and check it with: douse version'
        return
    }
    $first = Find-FirstDouse $sessionPath
    if ($first -and -not (Test-SamePath $first $Target)) {
        Write-Warning "$first comes before $Directory on your PATH, so the douse command still runs that copy. Remove it or move $Directory earlier in PATH"
        return
    }
    Write-Host 'douse is on your PATH. Open a new terminal and check it with: douse version'
}

function Install-Douse {
    Assert-Url '-BaseUrl' $BaseUrl
    Assert-Url '-ApiUrl' $ApiUrl
    $arch = Get-Arch
    if ($Version -eq 'latest') {
        $script:Tag = Resolve-Latest
    }
    else {
        $script:Tag = 'v' + ($Version -creplace '\Av', '')
        if (-not (Test-Tag $script:Tag)) {
            Fail "-Version needs a release such as v1.2.0, not: $Version"
        }
    }
    $archive = 'douse_{0}_windows_{1}.zip' -f $script:Tag.Substring(1), $arch
    $releaseUrl = '{0}/{1}' -f $BaseUrl.TrimEnd('/'), $script:Tag
    Write-Host "Installing douse $script:Tag for windows/$arch."

    $work = New-WorkDirectory
    try {
        $checksums = Join-Path $work 'checksums.txt'
        try {
            Get-File "$releaseUrl/checksums.txt" $checksums
        }
        catch {
            Fail "could not download checksums.txt from $releaseUrl ($($_.Exception.Message)). Check that $script:Tag is a published douse release"
        }
        Confirm-Signature $releaseUrl $checksums $work
        $archivePath = Join-Path $work $archive
        try {
            Get-File "$releaseUrl/$archive" $archivePath
        }
        catch {
            Fail "could not download $archive from $releaseUrl ($($_.Exception.Message)). Check that $script:Tag is published with a build for windows/$arch"
        }
        Confirm-Checksum $checksums $archivePath $archive
        $extractDir = Join-Path $work 'extract'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        [System.IO.Compression.ZipFile]::ExtractToDirectory($archivePath, $extractDir)
        $extracted = Join-Path $extractDir 'douse.exe'
        if (-not (Test-Path -LiteralPath $extracted -PathType Leaf)) {
            Fail "$archive does not contain douse.exe"
        }

        $installDir = $Dir
        if (-not $installDir) {
            $installDir = Get-DefaultDir
        }
        New-Item -ItemType Directory -Force -Path $installDir | Out-Null
        $installDir = (Resolve-Path -LiteralPath $installDir).ProviderPath.TrimEnd('\')
        if ($installDir.Contains(';')) {
            Fail "$installDir contains a semicolon, so it can never be on PATH; choose another -Dir"
        }
        $target = Join-Path $installDir 'douse.exe'
        if (Test-Path -LiteralPath $target -PathType Container) {
            Fail "$target is a directory, not douse.exe"
        }
        Remove-StaleCopies $installDir
        $previous = Get-InstalledVersion $target

        # Stage the new binary next to the old one, check that it runs, and
        # only then move it into place.
        $staged = Join-Path $installDir ('douse.staged-{0}.exe' -f $PID)
        try {
            Copy-Item -LiteralPath $extracted -Destination $staged -Force
        }
        catch {
            Fail "could not write to $installDir ($($_.Exception.Message)). Choose a directory you own with -Dir; this script never needs administrator rights"
        }
        try {
            Test-Binary $staged
            Move-IntoPlace $staged $target
        }
        catch {
            Remove-Item -LiteralPath $staged -Force -ErrorAction SilentlyContinue
            throw
        }
    }
    finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }

    if (-not $previous) {
        Write-Host "Installed douse $script:Tag at $target."
    }
    elseif ($previous -ceq $script:Tag) {
        Write-Host "Reinstalled douse $script:Tag at $target."
    }
    else {
        Write-Host "Updated douse from $previous to $script:Tag at $target."
    }
    Write-PathStatus $installDir $target
}

function Uninstall-Douse {
    $installDir = $Dir
    if (-not $installDir) {
        $installDir = Get-DefaultDir
    }
    if (-not (Test-Path -LiteralPath $installDir -PathType Container)) {
        Write-Host "douse is not installed in $installDir."
        return
    }
    $installDir = (Resolve-Path -LiteralPath $installDir).ProviderPath.TrimEnd('\')
    Remove-StaleCopies $installDir
    $target = Join-Path $installDir 'douse.exe'
    if (Test-Path -LiteralPath $target -PathType Leaf) {
        try {
            Remove-Item -LiteralPath $target -Force
        }
        catch {
            Fail "could not remove $target ($($_.Exception.Message)). If douse is running, stop it and run this again"
        }
        Write-Host "Removed $target."
    }
    else {
        Write-Host "douse is not installed in $installDir."
    }

    if (@(Get-ChildItem -LiteralPath $installDir -Force).Count -eq 0) {
        Remove-Item -LiteralPath $installDir -Force
        if (-not $Dir) {
            # The default directory is %LOCALAPPDATA%\Programs\douse\bin; drop
            # the douse folder too once nothing else is in it.
            $parent = Split-Path -Parent $installDir
            if (@(Get-ChildItem -LiteralPath $parent -Force).Count -eq 0) {
                Remove-Item -LiteralPath $parent -Force
            }
        }
        if (Update-UserPath $installDir $false) {
            Write-Host "Removed $installDir from your user PATH."
        }
    }
    elseif (Test-PathListed $installDir (Get-NewSessionPath)) {
        Write-Host "$installDir holds other files, so it stays on your PATH."
    }

    $remaining = Find-FirstDouse (Get-NewSessionPath)
    if ($remaining) {
        Write-Warning "another douse is still on your PATH at $remaining"
    }
    if ($env:USERPROFILE) {
        foreach ($name in @('.douse', '.capgate')) {
            $data = Join-Path $env:USERPROFILE $name
            if (Test-Path -LiteralPath $data -PathType Container) {
                Write-Host "Your douse data (audit log, approvals and cache) is still in $data. Delete it yourself if you no longer need it."
            }
        }
    }
}

try {
    if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
        Fail 'install.ps1 installs douse on Windows; on Linux and macOS use install.sh (see docs/INSTALL.md)'
    }
    if ($VerifySignature -and $NoVerifySignature) {
        Fail 'choose either -VerifySignature or -NoVerifySignature, not both'
    }
    if ($PSVersionTable.PSEdition -ne 'Core') {
        # Windows PowerShell 5.1 may still default to TLS 1.0, which GitHub
        # refuses.
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }
    if ($Uninstall) {
        Uninstall-Douse
    }
    else {
        Install-Douse
    }
    exit 0
}
catch {
    [Console]::Error.WriteLine("douse installer: error: $($_.Exception.Message)")
    exit 1
}
