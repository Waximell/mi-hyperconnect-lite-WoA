param([Parameter(Mandatory)][string]$pkgDir)
$ErrorActionPreference = 'Stop'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
# Optional release cache: only package the exact archive pinned in the Rust catalog.
$catalogText = Get-Content -LiteralPath (Join-Path $RepoRoot 'crates/core/src/modules.rs') -Raw -Encoding UTF8
$cacheRoot = Join-Path $RepoRoot 'module-cache'
foreach ($entry in [regex]::Matches($catalogText, '(?s)asset_name:\s*"([A-Za-z0-9._-]+\.zip)"[^{}]*?sha256:\s*"([a-fA-F0-9]{64})"')) {
    $name = $entry.Groups[1].Value
    $archive = Join-Path $cacheRoot $name
    if (!(Test-Path -LiteralPath $archive -PathType Leaf)) {
        Write-Warning "Missing optional $name in module-cache. Online installation requires a public release."
        continue
    }
    $cacheOut = Join-Path $pkgDir 'module-cache'
    New-Item -ItemType Directory -Path $cacheOut -Force | Out-Null
    $cached = Join-Path $cacheOut $name
    Copy-Item -LiteralPath $archive -Destination $cached
    if ((Get-FileHash -LiteralPath $cached -Algorithm SHA256).Hash -ne $entry.Groups[2].Value) {
        throw "Module archive digest mismatch for $name"
    }
}
