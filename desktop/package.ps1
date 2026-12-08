[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$GoPath = 'go.exe'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$desktop = $PSScriptRoot
$repo = Split-Path -Parent $desktop
$output = [IO.Path]::GetFullPath($OutputDirectory)
$relative = [IO.Path]::GetRelativePath($repo, $output)
if ($relative -eq '.' -or (-not [IO.Path]::IsPathRooted($relative) -and $relative -ne '..' -and -not $relative.StartsWith('..\'))) {
    throw 'Use a new output directory outside the repository.'
}
if (Test-Path -LiteralPath $output) {
    throw 'The output directory already exists. Choose a new directory.'
}
if (-not (Test-Path -LiteralPath (Join-Path $desktop 'frontend/dist/index.html') -PathType Leaf)) {
    throw 'Build the production frontend before packaging Desktop.'
}

$env:GOOS = 'windows'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
$env:GOWORK = 'off'
$env:GOTOOLCHAIN = 'local'
$goVersion = & $GoPath version
if ($LASTEXITCODE -ne 0 -or $goVersion -notmatch '^go version go1\.27\.4 windows/amd64$') {
    throw 'Packaging requires Go 1.27.4 on Windows AMD64.'
}

$files = [ordered]@{
    'README.md'                 = Join-Path $desktop 'README.md'
    'ARCHITECTURE.md'           = Join-Path $desktop 'ARCHITECTURE.md'
    'LICENSE'                   = Join-Path $repo 'LICENSE'
    'THIRD_PARTY_NOTICES.md'    = Join-Path $desktop 'THIRD_PARTY_NOTICES.md'
    'CTFPROOF-ENGINE-NOTICES.md' = Join-Path $repo 'THIRD_PARTY_NOTICES.md'
}
$approved = @{
    'github.com/wailsapp/wails/v3' = @('wails','LICENSE')
    'github.com/go-ole/go-ole'     = @('go-ole','LICENSE')
    'golang.org/x/sys'             = @('x-sys','LICENSE','PATENTS')
    'go.yaml.in/yaml/v4'           = @('go-yaml','LICENSE','NOTICE')
}
$npmRuntime = @{
    '@wailsio/runtime' = 'wails-runtime'
    'react'            = 'react'
    'react-dom'        = 'react-dom'
    'scheduler'        = 'scheduler'
}
$pattern = '^LICENSE(?:[._-].*)?$'

Push-Location -LiteralPath $desktop
try {
    $packages = & $GoPath list -mod=readonly -tags production -deps -f '{{if .Module}}{{.Module.Path}}|{{.Module.Dir}}{{end}}' .
    if ($LASTEXITCODE) { throw 'Could not enumerate compiled Go modules.' }
    $observed = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($module in @($packages | Where-Object { $_ } | Sort-Object -Unique)) {
        $parts = $module.Split('|', 2)
        $name = $parts[0]
        if ($name -in @('ctfproof.local/ctfproof', 'ctfproof.local/ctfproof/desktop')) { continue }
        if (-not $approved.ContainsKey($name)) { throw "Unreviewed Desktop Go module: $name" }
        $null = $observed.Add($name)
        $notice = $approved[$name]
        foreach ($license in $notice[1..($notice.Count - 1)]) {
            $files.Add("licenses/$($notice[0])/$license", (Join-Path $parts[1] $license))
        }
    }
    if ($observed.Count -ne $approved.Count) { throw 'The Desktop Go module notice set changed.' }

    $goroot = & $GoPath env GOROOT
    if ($LASTEXITCODE) { throw 'Could not locate the Go licence.' }
    foreach ($license in @('LICENSE','PATENTS')) {
        $files.Add("licenses/go/$license", (Join-Path $goroot $license))
    }
    $lock = Get-Content -LiteralPath 'frontend/package-lock.json' -Raw | ConvertFrom-Json -AsHashtable
    $lockedRuntime = @($lock.packages.GetEnumerator() | Where-Object {
        $_.Key.StartsWith('node_modules/') -and $_.Value['dev'] -ne $true
    })
    if ($lockedRuntime.Count -ne $npmRuntime.Count) { throw 'The frontend runtime notice set changed.' }
    foreach ($entry in $lockedRuntime) {
        $name = $entry.Key.Substring('node_modules/'.Length)
        if (-not $npmRuntime.ContainsKey($name)) { throw "Unreviewed frontend runtime module: $name" }
        $folder = Join-Path (Join-Path $desktop 'frontend') $entry.Key
        $texts = @(Get-ChildItem -LiteralPath $folder -File | Where-Object {
            $_.Name -match $pattern -or $_.Name -match '^(NOTICE|PATENTS)(?:[._-].*)?$'
        } | Sort-Object Name)
        if (-not @($texts | Where-Object { $_.Name -match $pattern }).Count) {
            # The exact Wails v3.1.0 npm tarball declares MIT but omits LICENSE.
            # Its npm gitHead matches the source commit of the locked Go module.
            $integrity = 'sha512-noEAedvRyO8TLCrqhGwzrp+mbMxAIDa2rYmdJQOzvJV9MxgaZeXAJGNBiMiKMTSSy4ESOtQi4VH/5heSzi6ZmA=='
            if ($name -cne '@wailsio/runtime' -or $entry.Value.version -cne '3.1.0' -or $entry.Value.integrity -cne $integrity) {
                throw "Missing runtime licence: $name"
            }
            $files.Add('licenses/wails-runtime/LICENSE', $files['licenses/wails/LICENSE'])
        }
        foreach ($text in $texts) {
            $files.Add("licenses/$($npmRuntime[$name])/$($text.Name)", $text.FullName)
        }
    }
    foreach ($file in $files.Values) {
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw 'A required distribution document or licence is missing.' }
    }

    New-Item -ItemType Directory -Path $output | Out-Null
    $assetBase = 'ctfproof-desktop-v2.0.0-windows-amd64'
    $exe = Join-Path $output "$assetBase.exe"
    & $GoPath build -mod=readonly -tags production -trimpath -buildvcs=false '-ldflags=-s -w -H windowsgui' -o $exe .
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Windows Desktop build failed.' }
    $files.Add("$assetBase.exe", $exe)

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = Join-Path $output "$assetBase.zip"
    $zipTime = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
    $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($name in @($files.Keys | Sort-Object -CaseSensitive)) {
            $entry = $archive.CreateEntry($name, [IO.Compression.CompressionLevel]::Optimal)
            $entry.LastWriteTime = $zipTime
            $entry.ExternalAttributes = 0
            $in = [IO.File]::OpenRead($files[$name])
            try {
                $out = $entry.Open()
                try { $in.CopyTo($out) }
                finally { $out.Dispose() }
            }
            finally { $in.Dispose() }
        }
    }
    finally { $archive.Dispose() }

    $archive = [IO.Compression.ZipFile]::OpenRead($zip)
    try {
        if (@($archive.Entries).Count -ne $files.Count) { throw 'Unexpected ZIP entry count.' }
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($entry in $archive.Entries) {
            if ((-not $files.Contains($entry.FullName)) -or (-not $seen.Add($entry.FullName))) {
                throw 'Unexpected ZIP member.'
            }
            $in = $entry.Open()
            try { $zipHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($in)) }
            finally { $in.Dispose() }
            $sourceHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $files[$entry.FullName]).Hash
            if ($zipHash -cne $sourceHash) { throw "ZIP member differs from the input: $($entry.FullName)" }
        }
    }
    finally { $archive.Dispose() }

    $lines = foreach ($asset in @($exe, $zip)) {
        $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $asset).Hash.ToLowerInvariant()
        "$hash  $([IO.Path]::GetFileName($asset))"
    }
    $sums = Join-Path $output 'SHA256SUMS.txt'
    [IO.File]::WriteAllLines($sums, $lines, [Text.UTF8Encoding]::new($false))
    foreach ($line in [IO.File]::ReadAllLines($sums)) {
        if ($line -notmatch '^([a-f0-9]{64})  (ctfproof-desktop-v2\.0\.0-windows-amd64\.(?:exe|zip))$') {
            throw 'Invalid checksum entry.'
        }
        $actual = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $output $Matches[2])).Hash.ToLowerInvariant()
        if ($actual -cne $Matches[1]) { throw 'The distribution checksum failed verification.' }
    }
    Write-Output "Verified Windows Desktop distribution: $output"
}
finally { Pop-Location }
