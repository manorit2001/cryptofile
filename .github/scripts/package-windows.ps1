# Build into fresh directories; never reuse a previous preview.
param([Parameter(Mandatory)][string]$Archive)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows is required' }
foreach ($tool in 'cargo', 'flutter') {
  if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) { throw "Missing tool: $tool" }
}
$root = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$client = Join-Path $root 'client'
$build = Join-Path $client 'build/windows'
$release = Join-Path $build 'x64/runner/Release'
$archivePath = [IO.Path]::GetFullPath($Archive)
if ([IO.Path]::GetExtension($archivePath) -ne '.zip') { throw 'Archive must end in .zip' }
if (Test-Path -LiteralPath $archivePath) { throw "Archive already exists: $archivePath" }
if (-not (Test-Path -LiteralPath (Split-Path -Parent $archivePath) -PathType Container)) { throw 'Archive parent directory is missing' }
if (Test-Path -LiteralPath $build) { throw "Windows build directory already exists; move it aside first: $build" }
if (-not (Test-Path -LiteralPath (Join-Path $client '.dart_tool/package_config.json') -PathType Leaf)) { throw 'Flutter dependencies are not prepared' }
$target = Join-Path $env:TEMP ("cryptofile-cargo-" + [guid]::NewGuid().ToString('N'))
$oldTarget = $env:CARGO_TARGET_DIR
try {
  $env:CARGO_TARGET_DIR = $target
  Push-Location $root
  try {
    & cargo build --release --workspace --locked --offline
    if ($LASTEXITCODE -ne 0) { throw 'Cargo build failed' }
  } finally { Pop-Location }
  Push-Location $client
  try {
    & flutter pub get --offline --enforce-lockfile
    if ($LASTEXITCODE -ne 0) { throw 'Offline Flutter dependency check failed' }
    & flutter build windows --release --no-pub "--dart-define=CRYPTOFILE_PASSKEY_RP=$env:CRYPTOFILE_PASSKEY_RP"
    if ($LASTEXITCODE -ne 0) { throw 'Flutter build failed' }
  } finally { Pop-Location }
  foreach ($file in 'vault.exe', 'vault_bridge.dll') {
    $source = Join-Path $target "release/$file"
    if (-not (Test-Path -LiteralPath $source -PathType Leaf) -or (Get-Item -LiteralPath $source).Length -eq 0) { throw "Missing or empty Rust artifact: $source" }
    Copy-Item -LiteralPath $source -Destination $release
  }
  foreach ($file in 'cryptofile.exe', 'flutter_windows.dll', 'vault.exe', 'vault_bridge.dll', 'data/app.so', 'data/icudtl.dat', 'data/flutter_assets/AssetManifest.bin') {
    $path = Join-Path $release $file
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path).Length -eq 0) { throw "Missing or empty package file: $path" }
  }
  # Search only the package and System32, never a developer's PATH.
  Add-Type -Namespace Cryptofile -Name PackageCheck -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode, SetLastError=true)]
public static extern System.IntPtr LoadLibraryEx(string path, System.IntPtr file, uint flags);
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern bool FreeLibrary(System.IntPtr module);
'@
  $module = [Cryptofile.PackageCheck]::LoadLibraryEx((Join-Path $release 'vault_bridge.dll'), [IntPtr]::Zero, 0x900)
  if ($module -eq [IntPtr]::Zero) { throw "Packaged Windows bridge failed to load: $([Runtime.InteropServices.Marshal]::GetLastWin32Error())" }
  [void][Cryptofile.PackageCheck]::FreeLibrary($module)
  Compress-Archive -Path (Join-Path $release '*') -DestinationPath $archivePath
  Write-Host "Created $archivePath"
} finally {
  $env:CARGO_TARGET_DIR = $oldTarget
  Write-Host "Rust build directory retained: $target"
}
