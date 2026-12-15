<#
Checks install.ps1 end to end the way docs/INSTALL.md tells people to use it:
check the script against checksums.txt, install a release with -AddToPath,
open a new terminal that finds douse, run a protected npm install through it,
upgrade to a newer release while douse is running, and uninstall. A local web
server stands in for GitHub, so nothing comes from a published release.

Usage: pwsh -File scripts/ci/installer-smoke.ps1 -Release DIR -Tag v1.2.0

Release holds a snapshot release (the archives, checksums.txt and the install
scripts) whose binaries report Tag. The newer release for the upgrade is built
from this checkout with go. The npm install needs node and npm on PATH and
reaches the public npm registry.

install.ps1 installs into the real %LOCALAPPDATA% and changes the user PATH of
the account that runs it, so this script runs only where CI is true, such as a
disposable GitHub Actions runner. It puts the user PATH back at the end.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Release,
    [Parameter(Mandatory = $true)][string]$Tag
)

Set-StrictMode -Version 3.0
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

if ($env:CI -ne 'true') {
    throw 'installer-smoke.ps1 changes the user PATH, so it runs only on a disposable CI runner (CI=true)'
}

function Write-Step([string]$Message) {
    Write-Host ''
    Write-Host "== $Message"
}

function Assert-True([bool]$Condition, [string]$Message) {
    if (-not $Condition) {
        throw "installer smoke: $Message"
    }
}

function Assert-Line([string[]]$Lines, [string]$Expected) {
    Assert-True ($Lines -ccontains $Expected) "expected the line `"$Expected`""
}

function Get-FreePort {
    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    try {
        return $listener.LocalEndpoint.Port
    }
    finally {
        $listener.Stop()
    }
}

function Wait-Url([string]$Url) {
    for ($i = 0; $i -lt 200; $i++) {
        try {
            Invoke-WebRequest -Uri $Url -UseBasicParsing | Out-Null
            return
        }
        catch {
            Start-Sleep -Milliseconds 100
        }
    }
    throw "installer smoke: nothing answers at $Url"
}

# Invoke-Program runs a program with the given environment changes, prints its
# output and returns the exit code and the output lines. ArgumentList quotes
# each argument for the Windows command line.
function Invoke-Program([string]$FilePath, [string[]]$Arguments, [hashtable]$Environment, [string]$WorkingDirectory) {
    $info = [Diagnostics.ProcessStartInfo]::new($FilePath)
    foreach ($argument in $Arguments) {
        $info.ArgumentList.Add($argument)
    }
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    if ($WorkingDirectory) {
        $info.WorkingDirectory = $WorkingDirectory
    }
    if ($Environment) {
        foreach ($name in @($Environment.Keys)) {
            if ($null -eq $Environment[$name]) {
                $info.Environment.Remove($name) | Out-Null
            }
            else {
                $info.Environment[$name] = $Environment[$name]
            }
        }
    }
    $process = [Diagnostics.Process]::Start($info)
    $stdout = $process.StandardOutput.ReadToEndAsync()
    $stderr = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $lines = @($stdout.Result -split "`r?`n" | Where-Object { $_ -ne '' })
    $lines | ForEach-Object { Write-Host $_ }
    if ($stderr.Result.Trim()) {
        Write-Host $stderr.Result.TrimEnd()
    }
    return [pscustomobject]@{
        ExitCode = $process.ExitCode
        Lines    = $lines
    }
}

# Invoke-Installer runs the checked install.ps1 as docs/INSTALL.md does, with
# Windows PowerShell 5.1.
function Invoke-Installer([string[]]$Arguments) {
    $all = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $installScript) + $Arguments
    $result = Invoke-Program $windowsPowerShell $all $null $download
    Assert-True ($result.ExitCode -eq 0) "install.ps1 $($Arguments -join ' ') exited with $($result.ExitCode)"
    return $result.Lines
}

# Get-NewSessionPath returns the PATH that a newly opened terminal gets: the
# machine PATH and then the user PATH, as stored in the registry.
function Get-NewSessionPath {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    return (@($machine, $user) | Where-Object { $_ }) -join ';'
}

# Invoke-NewTerminal runs a PowerShell command in a new pwsh whose PATH is the
# one a newly opened terminal gets. node is added at the end because
# actions/setup-node puts it on the job's PATH only, not in the registry.
function Invoke-NewTerminal([string]$Command, [string]$WorkingDirectory) {
    $environment = @{ Path = "$(Get-NewSessionPath);$nodeDir" }
    foreach ($name in @([Environment]::GetEnvironmentVariables().Keys)) {
        if ($name -match '\Anpm_config_') {
            $environment[$name] = $null
        }
    }
    foreach ($name in $npmSettings.Keys) {
        $environment[$name] = $npmSettings[$name]
    }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($Command))
    return Invoke-Program $pwsh @('-NoProfile', '-NonInteractive', '-EncodedCommand', $encoded) $environment $WorkingDirectory
}

function Get-Field($Object, [string]$Name) {
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return $null
    }
    return $property.Value
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).ProviderPath
$Release = (Resolve-Path $Release).ProviderPath
$windowsPowerShell = (Get-Command powershell.exe -CommandType Application | Select-Object -First 1).Source
$pwsh = (Get-Process -Id $PID).Path
$python = (Get-Command python -CommandType Application | Select-Object -First 1).Source
$nodeDir = Split-Path -Parent (Get-Command node -CommandType Application | Select-Object -First 1).Source
$installDir = Join-Path $env:LOCALAPPDATA 'Programs\douse\bin'
$target = Join-Path $installDir 'douse.exe'
$dataDir = Join-Path $env:USERPROFILE '.douse'

$work = Join-Path ([IO.Path]::GetTempPath()) ('douse-installer-smoke-' + [Guid]::NewGuid().ToString('N'))
$site = Join-Path $work 'site'
$download = Join-Path $work 'download'
$project = Join-Path $work 'project'
$npmDir = Join-Path $work 'npm'
$installScript = Join-Path $download 'install.ps1'
foreach ($directory in @($work, $site, $download, $project, $npmDir, (Join-Path $site 'api'), (Join-Path $site "releases\download\$Tag"))) {
    New-Item -ItemType Directory -Force -Path $directory | Out-Null
}
[IO.File]::WriteAllText((Join-Path $npmDir 'user.npmrc'), '')
[IO.File]::WriteAllText((Join-Path $npmDir 'global.npmrc'), '')
[IO.File]::WriteAllText((Join-Path $project 'package.json'), '{"name":"douse-ci-fixture","version":"1.0.0","private":true}')
$npmSettings = @{
    NPM_CONFIG_USERCONFIG    = (Join-Path $npmDir 'user.npmrc')
    NPM_CONFIG_GLOBALCONFIG  = (Join-Path $npmDir 'global.npmrc')
    NPM_CONFIG_REGISTRY      = 'https://registry.npmjs.org/'
    NPM_CONFIG_CACHE         = (Join-Path $npmDir 'cache')
    NPM_CONFIG_FETCH_RETRIES = '0'
    NPM_CONFIG_FETCH_TIMEOUT = '30000'
    NPM_CONFIG_IGNORE_SCRIPTS = 'true'
    NPM_CONFIG_AUDIT         = 'false'
    NPM_CONFIG_FUND          = 'false'
}

# Keep the user Path as it was, and start it with an entry that must stay
# unexpanded, which shows that install.ps1 keeps the value's REG_EXPAND_SZ kind.
$environmentKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey('Environment')
$noExpand = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
$originalPath = $environmentKey.GetValue('Path', $null, $noExpand)
$originalKind = $null
if ($null -ne $originalPath) {
    $originalKind = $environmentKey.GetValueKind('Path')
}
$sentinel = '%USERPROFILE%\douse-smoke-sentinel'
$seeded = $sentinel
if ($originalPath) {
    $seeded = "$sentinel;$originalPath"
}
$environmentKey.SetValue('Path', $seeded, [Microsoft.Win32.RegistryValueKind]::ExpandString)

$server = $null
$douse = $null
try {
    Write-Step "Serve the $Tag release from a local web server"
    # Only the files: a GoReleaser dist directory also holds build directories.
    Get-ChildItem -LiteralPath $Release -File | Copy-Item -Destination (Join-Path $site "releases\download\$Tag")
    foreach ($file in @('checksums.txt', 'install.ps1', ('douse_{0}_windows_amd64.zip' -f $Tag.Substring(1)))) {
        Assert-True (Test-Path -LiteralPath (Join-Path $site "releases\download\$Tag\$file") -PathType Leaf) "$Release has no $file"
    }
    [IO.File]::WriteAllText((Join-Path $site 'api\latest'), "{`"tag_name`": `"$Tag`"}")
    $port = Get-FreePort
    $server = Start-Process -FilePath $python -ArgumentList "-I -u -m http.server --bind 127.0.0.1 --directory `"$site`" $port" -NoNewWindow -PassThru
    $base = "http://127.0.0.1:$port/releases/download"
    $api = "http://127.0.0.1:$port/api/latest"
    Wait-Url $api

    Write-Step 'Download install.ps1 and checksums.txt and check the script'
    Invoke-WebRequest -Uri "$base/$Tag/install.ps1" -OutFile $installScript -UseBasicParsing
    Invoke-WebRequest -Uri "$base/$Tag/checksums.txt" -OutFile (Join-Path $download 'checksums.txt') -UseBasicParsing
    $hash = (Get-FileHash -Algorithm SHA256 $installScript).Hash.ToLower()
    Assert-True ([bool](Select-String -Path (Join-Path $download 'checksums.txt') -Pattern "^$hash  install\.ps1$" -Quiet)) 'install.ps1 does not match checksums.txt'

    Write-Step 'A new terminal has no douse yet'
    $result = Invoke-NewTerminal 'if (Get-Command douse -ErrorAction SilentlyContinue) { exit 1 }' $project
    Assert-True ($result.ExitCode -eq 0) 'douse is on PATH before the install'

    Write-Step "Install $Tag with -AddToPath"
    $lines = Invoke-Installer @('-Version', $Tag, '-AddToPath', '-BaseUrl', $base, '-ApiUrl', $api)
    Assert-Line $lines ('Verified douse_{0}_windows_amd64.zip against checksums.txt (SHA-256).' -f $Tag.Substring(1))
    Assert-Line $lines "Installed douse $Tag at $target."
    Assert-Line $lines "Added $installDir to your user PATH."
    Assert-Line $lines 'douse is on your PATH. Open a new terminal and check it with: douse version'
    Assert-True ($environmentKey.GetValueKind('Path') -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) 'the user Path is no longer REG_EXPAND_SZ'
    $rawPath = [string]$environmentKey.GetValue('Path', '', $noExpand)
    Assert-True ($rawPath -ceq "$installDir;$seeded") "the user Path is now $rawPath"

    Write-Step "A new terminal finds douse $Tag"
    $result = Invoke-NewTerminal '(Get-Command douse).Source; douse version' $project
    Assert-True ($result.ExitCode -eq 0) 'the new terminal could not run douse'
    Assert-Line $result.Lines $target
    Assert-Line $result.Lines "douse $Tag"
    $result = Invoke-Program (Join-Path $env:SystemRoot 'System32\cmd.exe') @('/d', '/c', 'douse version') @{ Path = Get-NewSessionPath } $project
    Assert-True ($result.ExitCode -eq 0) 'cmd.exe could not run douse'
    Assert-Line $result.Lines "douse $Tag"

    Write-Step 'douse protects an npm install in the new terminal'
    $result = Invoke-NewTerminal @'
douse run -- cmd.exe /d /c npm install --save-exact --ignore-scripts --no-audit --no-fund semver@7.7.2
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
douse audit --json | Out-File -Encoding utf8 -FilePath audit.json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node node_modules/semver/bin/semver.js 1.2.3 | Out-File -Encoding utf8 -FilePath semver.txt
exit $LASTEXITCODE
'@ $project
    Assert-True ($result.ExitCode -eq 0) "the protected npm install exited with $($result.ExitCode)"
    $events = @(Get-Content -Raw -LiteralPath (Join-Path $project 'audit.json') | ConvertFrom-Json)
    $allowed = @($events | Where-Object {
            (Get-Field $_ 'package') -eq 'semver' -and (Get-Field $_ 'new_version') -eq '7.7.2' -and
            (Get-Field $_ 'decision') -in @('ALLOW_FAST_LANE', 'ALLOW_WARN', 'ALLOW_APPROVED')
        })
    Assert-True ($allowed.Count -gt 0) 'douse recorded no allow decision for semver@7.7.2'
    Assert-Line @(Get-Content -LiteralPath (Join-Path $project 'semver.txt')) '1.2.3'
    Assert-True (Test-Path -LiteralPath $dataDir -PathType Container) "douse kept no data in $dataDir"

    $parts = ($Tag -replace '-.*\z', '').Split('.')
    $next = '{0}.{1}.{2}' -f $parts[0], $parts[1], ([int]$parts[2] + 1)
    Write-Step "Publish $next, built from this checkout"
    $nextArchive = 'douse_{0}_windows_amd64.zip' -f $next.Substring(1)
    $nextDir = Join-Path $site "releases\download\$next"
    $buildDir = Join-Path $work 'build'
    New-Item -ItemType Directory -Force -Path $nextDir, $buildDir | Out-Null
    $env:CGO_ENABLED = '0'
    $result = Invoke-Program (Get-Command go -CommandType Application | Select-Object -First 1).Source @('build', '-trimpath', '-ldflags', "-s -w -X main.version=$next", '-o', (Join-Path $buildDir 'douse.exe'), './cmd/douse') $null $repo
    Assert-True ($result.ExitCode -eq 0) "go build exited with $($result.ExitCode)"
    Compress-Archive -Path (Join-Path $buildDir 'douse.exe') -DestinationPath (Join-Path $nextDir $nextArchive)
    $hash = (Get-FileHash -Algorithm SHA256 (Join-Path $nextDir $nextArchive)).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $nextDir 'checksums.txt'), "$hash  $nextArchive`n")
    [IO.File]::WriteAllText((Join-Path $site 'api\latest'), "{`"tag_name`": `"$next`"}")

    Write-Step 'Upgrade to the latest release while douse is running'
    $dousePort = Get-FreePort
    $startData = Join-Path $work 'start-data'
    $douse = Start-Process -FilePath $target -ArgumentList "start --addr 127.0.0.1:$dousePort --data-dir `"$startData`" --osv=false" -NoNewWindow -PassThru
    Wait-Url "http://127.0.0.1:$dousePort/healthz"
    $lines = Invoke-Installer @('-BaseUrl', $base, '-ApiUrl', $api)
    Assert-Line $lines "Verified $nextArchive against checksums.txt (SHA-256)."
    Assert-Line $lines "Updated douse from $Tag to $next at $target."
    Assert-True (@($lines | Where-Object { $_.StartsWith('The previous douse.exe is still running, so it stays as ') }).Count -eq 1) 'install.ps1 did not set the running douse.exe aside'
    Assert-True (-not $douse.HasExited) 'the running douse stopped during the upgrade'
    Invoke-WebRequest -Uri "http://127.0.0.1:$dousePort/healthz" -UseBasicParsing | Out-Null
    Stop-Process -Id $douse.Id
    $douse.WaitForExit()
    $douse = $null
    $result = Invoke-NewTerminal 'douse version' $project
    Assert-Line $result.Lines "douse $next"

    Write-Step 'Uninstall'
    $lines = Invoke-Installer @('-Uninstall')
    Assert-Line $lines "Removed $target."
    Assert-Line $lines "Removed $installDir from your user PATH."
    Assert-Line $lines "Your douse data (audit log, approvals and cache) is still in $dataDir. Delete it yourself if you no longer need it."
    Assert-True (-not (Test-Path -LiteralPath $installDir)) "$installDir is still there"
    Assert-True (Test-Path -LiteralPath $dataDir -PathType Container) 'the uninstall removed the douse data'
    Assert-True ($environmentKey.GetValueKind('Path') -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) 'the user Path is no longer REG_EXPAND_SZ'
    $rawPath = [string]$environmentKey.GetValue('Path', '', $noExpand)
    Assert-True ($rawPath -ceq $seeded) "the user Path is now $rawPath"
    $result = Invoke-NewTerminal 'if (Get-Command douse -ErrorAction SilentlyContinue) { exit 1 }' $project
    Assert-True ($result.ExitCode -eq 0) 'a new terminal still finds douse after the uninstall'

    Write-Step "install.ps1 installed, upgraded and removed douse $Tag on windows/amd64"
}
finally {
    if ($null -ne $douse -and -not $douse.HasExited) {
        Stop-Process -Id $douse.Id -ErrorAction SilentlyContinue
    }
    if ($null -ne $server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -ErrorAction SilentlyContinue
    }
    if ($null -ne $originalPath) {
        $environmentKey.SetValue('Path', $originalPath, $originalKind)
    }
    else {
        $environmentKey.DeleteValue('Path', $false)
    }
    $environmentKey.Close()
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
