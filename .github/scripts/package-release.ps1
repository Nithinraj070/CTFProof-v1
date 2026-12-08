[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$DistPath)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$tag = $env:RELEASE_TAG
if ($tag -notmatch '^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$') {
    throw 'RELEASE_TAG must be a semantic version tag such as v1.1.0.'
}

$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$dist = [System.IO.Path]::GetFullPath($DistPath)
if (-not (Test-Path -LiteralPath $dist -PathType Container)) { throw 'The release output directory does not exist.' }

$exeName = "ctfproof-$tag-windows-amd64.exe"
$zipName = "ctfproof-$tag-windows-amd64.zip"
$exePath = Join-Path $dist $exeName
$zipPath = Join-Path $dist $zipName
$sumPath = Join-Path $dist 'SHA256SUMS.txt'
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { throw 'The built Windows AMD64 executable is missing.' }
if ((Test-Path -LiteralPath $zipPath) -or (Test-Path -LiteralPath $sumPath)) { throw 'A ZIP or checksum output already exists; refusing to overwrite it.' }

$stage = Join-Path $dist ("package-stage-" + [guid]::NewGuid().ToString('N'))
$expectedEntries = @(
    $exeName,
    'README.md',
    'LICENSE',
    'THIRD_PARTY_NOTICES.md',
    'docs/cli.md',
    'docs/phase-2.3-content-exposure-policy.md'
)
try {
    New-Item -ItemType Directory -Path $stage | Out-Null
    foreach ($relative in $expectedEntries) {
        $sourceRelative = $relative -replace '/', [System.IO.Path]::DirectorySeparatorChar
        $source = Join-Path $root $sourceRelative
        if ($relative -eq $exeName) { $source = $exePath }
        if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw "Required release file is missing: $relative" }
        $destination = Join-Path $stage $sourceRelative
        $parent = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
        Copy-Item -LiteralPath $source -Destination $destination
    }

    Compress-Archive -Path (Join-Path $stage '*') -DestinationPath $zipPath -CompressionLevel Optimal
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($zipPath)
    try {
        $actualEntries = @($archive.Entries | ForEach-Object { $_.FullName }) | Sort-Object
        $expectedSorted = @($expectedEntries | Sort-Object)
        if (($actualEntries -join '|') -cne ($expectedSorted -join '|')) {
            throw 'Distribution ZIP entries do not match the explicit allowlist.'
        }
    }
    finally { $archive.Dispose() }
}
finally {
    if (Test-Path -LiteralPath $stage -PathType Container) { Remove-Item -LiteralPath $stage -Recurse -Force }
}

$sumLines = foreach ($filePath in @($exePath, $zipPath)) {
    $file = Get-Item -LiteralPath $filePath
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    "$hash  $($file.Name)"
}
[System.IO.File]::WriteAllText($sumPath, (($sumLines -join [System.Environment]::NewLine) + [System.Environment]::NewLine), [System.Text.UTF8Encoding]::new($false))
Write-Output "Prepared $exeName, $zipName, and SHA256SUMS.txt."
