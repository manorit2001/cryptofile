param([switch]$LocalBuild)
$ErrorActionPreference = 'Stop'

if (-not $LocalBuild -and ([string]::IsNullOrEmpty($env:CRYPTOFILE_PREVIEW_SHA) -or
    $env:CRYPTOFILE_PREVIEW_SHA -cne $env:GITHUB_SHA)) {
  throw 'Preview SHA must match the checked-out commit.'
}

$rp = $env:CRYPTOFILE_RP_ID
if ([string]::IsNullOrEmpty($rp) -or $rp.Length -gt 253 -or
    $rp -cnotmatch '\A[a-z0-9-]+(\.[a-z0-9-]+)+\z' -or
    @($rp.Split('.') | Where-Object { $_.Length -gt 63 -or $_.StartsWith('-') -or $_.EndsWith('-') }).Count -gt 0 -or
    $rp.Split('.')[-1] -cmatch '\A[0-9]+\z') {
  throw 'Preview RP ID is invalid.'
}

$id = $env:CRYPTOFILE_GOOGLE_CLIENT_ID
$secret = $env:CRYPTOFILE_GOOGLE_CLIENT_SECRET
if ([string]::IsNullOrEmpty($id) -or $id.Length -gt 8192 -or
    $id -cnotmatch '\A[!-~]+\z' -or !$id.EndsWith('.apps.googleusercontent.com', [StringComparison]::Ordinal) -or
    [string]::IsNullOrEmpty($secret) -or $secret.Length -gt 8192 -or $secret -cnotmatch '\A[!-~]+\z') {
  throw 'Preview Google desktop configuration is invalid.'
}
