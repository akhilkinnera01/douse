$ErrorActionPreference = "Stop"

# Reproducible, strictly air-gapped Docker benchmark harness for douse vs GuardDog 3.2.0.
# Decrypted samples stay in an ephemeral Docker volume and are never executed; the volume and
# the evaluator image are destroyed automatically in the finally block.

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Resolve-Path (Join-Path $ScriptDir "..\..")
$VolName = "douse-dd-corpus-$PID"
$ImgName = "douse-dd-eval:local"

try {
    Write-Host "[1/4] Building douse:local image..."
    docker build -t douse:local $RepoRoot
    if ($LASTEXITCODE -ne 0) { throw "douse:local build failed" }

    Write-Host "[2/4] Building hardened evaluator image ($ImgName, zero Node/npm)..."
    docker build -t $ImgName $ScriptDir
    if ($LASTEXITCODE -ne 0) { throw "evaluator image build failed" }

    Write-Host "[3/4] Stage A — Fetching pinned corpus into ephemeral Docker volume ($VolName)..."
    docker volume create $VolName | Out-Null
    docker run --rm `
        --cap-drop=ALL `
        --security-opt=no-new-privileges:true `
        --pids-limit=256 `
        --memory=1g `
        -v "${VolName}:/corpus" `
        $ImgName `
        python3 /bench/fetch_corpus.py
    if ($LASTEXITCODE -ne 0) { throw "Stage A fetch failed" }

    Write-Host "[4/4] Stage B — Running air-gapped evaluation (--network=none --read-only)..."
    docker run --rm `
        --network=none `
        --read-only `
        --cap-drop=ALL `
        --security-opt=no-new-privileges:true `
        --pids-limit=256 `
        --memory=2g `
        --tmpfs /tmp:rw,noexec,nosuid,size=512m `
        -v "${VolName}:/corpus:ro" `
        $ImgName `
        python3 /bench/run_benchmark.py
    if ($LASTEXITCODE -ne 0) { throw "Stage B evaluation failed" }
} finally {
    $ErrorActionPreference = "SilentlyContinue"
    Write-Host "[Cleanup] Destroying ephemeral Docker volume and evaluator image..."
    docker volume rm -f $VolName 2>&1 | Out-Null
    docker rmi -f $ImgName 2>&1 | Out-Null
}
