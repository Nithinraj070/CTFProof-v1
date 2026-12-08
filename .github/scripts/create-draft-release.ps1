[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$DistPath)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$repo = 'Nithinraj070/CTFProof-v1'
$tag = $env:GITHUB_REF_NAME
if ($tag -notmatch '^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$') { throw 'The release tag is not a supported semantic version.' }
if ([string]::IsNullOrWhiteSpace($env:GH_TOKEN)) { throw 'The workflow token is unavailable.' }

$tagCommit = git rev-parse --verify ("refs/tags/" + $tag + "^{commit}")
if ($LASTEXITCODE -ne 0 -or $tagCommit -cne $env:GITHUB_SHA) { throw 'The tag does not resolve to the triggering release commit.' }
$headCommit = git rev-parse --verify HEAD
if ($LASTEXITCODE -ne 0 -or $headCommit -cne $tagCommit) { throw 'HEAD does not match the triggering release commit.' }
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$notesPath = Join-Path $root "docs/releases/$tag.md"
if (-not (Test-Path -LiteralPath $notesPath -PathType Leaf)) { throw "Release notes are required at docs/releases/$tag.md." }
$notes = [System.IO.File]::ReadAllText($notesPath)

$dist = [System.IO.Path]::GetFullPath($DistPath)
$assetNames = @("ctfproof-$tag-windows-amd64.exe", "ctfproof-$tag-windows-amd64.zip", 'SHA256SUMS.txt')
$assetPaths = foreach ($name in $assetNames) {
    $path = Join-Path $dist $name
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Required release asset is missing: $name" }
    $path
}

$expectedAssets = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
foreach ($assetPath in $assetPaths) {
    $assetFile = Get-Item -LiteralPath $assetPath
    $assetHash = (Get-FileHash -LiteralPath $assetPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $expectedAssets.Add($assetFile.Name, @{ Size = $assetFile.Length; Digest = "sha256:$assetHash" })
}
$expectedSums = foreach ($name in $assetNames[0..1]) {
    "$($expectedAssets[$name].Digest.Substring(7))  $name"
}
$actualSums = [System.IO.File]::ReadAllLines((Join-Path $dist 'SHA256SUMS.txt'))
if (($actualSums -join [char]10) -cne ($expectedSums -join [char]10)) {
    throw 'SHA256SUMS.txt does not match the release executable and ZIP.'
}

function Get-VerifiedAssetNames($assets) {
    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($asset in $assets) {
        if (-not $expectedAssets.ContainsKey($asset.name) -or -not $names.Add($asset.name)) {
            throw 'The draft contains an unexpected or duplicate asset.'
        }
        $expected = $expectedAssets[$asset.name]
        if ($asset.state -cne 'uploaded' -or $asset.size -ne $expected.Size -or $asset.digest -cne $expected.Digest) {
            throw "The draft asset is incomplete or does not match the local bytes: $($asset.name)."
        }
    }
    $names
}

$api = "https://api.github.com/repos/$repo"
$headers = @{
    Authorization = "Bearer $env:GH_TOKEN"
    Accept = 'application/vnd.github+json'
    'X-GitHub-Api-Version' = '2022-11-28'
    'User-Agent' = 'CTFProof-release-workflow'
}
$existing = @()
for ($page = 1; ; $page++) {
    $batch = Invoke-RestMethod -Method Get -Uri "$api/releases?per_page=100&page=$page" -Headers $headers
    $existing += @($batch)
    if ($batch.Count -lt 100) { break }
}
$release = $existing | Where-Object { $_.tag_name -ceq $tag } | Select-Object -First 1
if ($release) {
    if (-not $release.draft) { throw 'A non-draft release already exists for this tag; refusing to modify it.' }
    if ($release.body -cne $notes) { throw 'An existing draft has different release notes; refusing to overwrite it.' }
}
else {
    $payload = @{
        tag_name = $tag
        target_commitish = $env:GITHUB_SHA
        name = "CTFProof $tag"
        body = $notes
        draft = $true
        prerelease = $false
        generate_release_notes = $false
    } | ConvertTo-Json -Depth 5 -Compress
    $release = Invoke-RestMethod -Method Post -Uri "$api/releases" -Headers $headers -ContentType 'application/json' -Body $payload
}

$uploadBase = $release.upload_url -replace '\{\?.*$', ''
$currentNames = @(Get-VerifiedAssetNames $release.assets)
foreach ($assetPath in $assetPaths) {
    $assetName = [System.IO.Path]::GetFileName($assetPath)
    if ($currentNames -ccontains $assetName) { continue }
    $uploadUri = "$($uploadBase)?name=$([System.Uri]::EscapeDataString($assetName))"
    $null = Invoke-RestMethod -Method Post -Uri $uploadUri -Headers $headers -ContentType 'application/octet-stream' -InFile $assetPath
}

$verified = Invoke-RestMethod -Method Get -Uri "$api/releases/$($release.id)" -Headers $headers
$verifiedNames = @(Get-VerifiedAssetNames $verified.assets)
if (-not $verified.draft -or $verified.tag_name -cne $tag -or $verifiedNames.Count -ne $assetNames.Count) {
    throw 'Draft release verification failed; expected exact tag, draft status, and three matching assets.'
}
Write-Output "Verified draft release for $tag with three matching assets."
