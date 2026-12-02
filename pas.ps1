$ErrorActionPreference = 'Stop'
$base = $env:PIONEER_APPS_RELEASE_BASE
if (-not $base) { $base = 'https://github.com/pioneerdotai/pas/releases/latest/download' }
$destination = $env:PIONEER_APPS_INSTALL_DIR
if (-not $destination) { $destination = Join-Path $env:LOCALAPPDATA 'Pioneer\AppsCLI\bin' }
$architecture = $env:PROCESSOR_ARCHITEW6432
if (-not $architecture) { $architecture = $env:PROCESSOR_ARCHITECTURE }
$architecture = switch ($architecture) {
    'AMD64' { 'x64' }
    'ARM64' { 'arm64' }
    default { throw 'This CPU architecture has no Pioneer Application Services build.' }
}
$asset = "pas-windows-$architecture.exe"
$work = Join-Path ([System.IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString())
New-Item -ItemType Directory -Path $work | Out-Null
try {
    $file = Join-Path $work $asset
    $checksum = Join-Path $work 'checksum'
    $base = $base.TrimEnd('/')
    Invoke-WebRequest -UseBasicParsing "$base/$asset" -OutFile $file
    Invoke-WebRequest -UseBasicParsing "$base/$asset.sha256" -OutFile $checksum
    $expected = ((Get-Content -Raw -LiteralPath $checksum).Trim() -split '\s+')[0]
    $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash
    if ($expected -notmatch '^[a-fA-F0-9]{64}$' -or $actual -ne $expected) {
        throw 'Pioneer Application Services download failed SHA-256 verification.'
    }
    New-Item -ItemType Directory -Force -Path $destination | Out-Null
    Copy-Item -LiteralPath $file -Destination (Join-Path $destination 'pas.exe') -Force
    $path = [Environment]::GetEnvironmentVariable('Path', 'User')
    if (($path -split ';') -notcontains $destination) {
        [Environment]::SetEnvironmentVariable('Path', (($path, $destination | Where-Object { $_ }) -join ';'), 'User')
    }
    if (($env:Path -split ';') -notcontains $destination) {
        $env:Path = "$env:Path;$destination"
    }
    Write-Host 'Installed Pioneer Application Services. Open a new terminal and run pas.'
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force
}
