param(
  [switch]$SkipSmoke,
  [string]$DebianMirror = $env:SDQP_DEBIAN_MIRROR,
  [string]$DebianSecurityMirror = $env:SDQP_DEBIAN_SECURITY_MIRROR,
  [string]$RustupDistServer = $env:SDQP_RUSTUP_DIST_SERVER,
  [string]$RustupUpdateRoot = $env:SDQP_RUSTUP_UPDATE_ROOT
)

$ErrorActionPreference = "Stop"
$composeProjectName = "sdqp-prod-sim"

function Invoke-ExternalCommand {
  param(
    [Parameter(Mandatory = $true)]
    [string]$Label,
    [Parameter(Mandatory = $true)]
    [string]$FilePath,
    [string[]]$ArgumentList = @()
  )

  Write-Host $Label
  & $FilePath @ArgumentList
  if ($LASTEXITCODE -ne 0) {
    throw "$Label failed with exit code $LASTEXITCODE"
  }
}

Invoke-ExternalCommand `
  -Label "Stopping existing SDQP prod-sim docker stack..." `
  -FilePath "docker" `
  -ArgumentList @("compose", "-p", $composeProjectName, "-f", "docker-compose.prod-sim.yml", "down", "--remove-orphans")

$buildArgs = @("compose", "-p", $composeProjectName, "-f", "docker-compose.prod-sim.yml", "build")
if ($DebianMirror) {
  $buildArgs += @("--build-arg", "DEBIAN_MIRROR=$DebianMirror")
}
if ($DebianSecurityMirror) {
  $buildArgs += @("--build-arg", "DEBIAN_SECURITY_MIRROR=$DebianSecurityMirror")
}
if ($RustupDistServer) {
  $buildArgs += @("--build-arg", "RUSTUP_DIST_SERVER=$RustupDistServer")
}
if ($RustupUpdateRoot) {
  $buildArgs += @("--build-arg", "RUSTUP_UPDATE_ROOT=$RustupUpdateRoot")
}

Invoke-ExternalCommand `
  -Label "Building SDQP prod-sim docker images..." `
  -FilePath "docker" `
  -ArgumentList $buildArgs

Invoke-ExternalCommand `
  -Label "Starting SDQP prod-sim docker stack..." `
  -FilePath "docker" `
  -ArgumentList @("compose", "-p", $composeProjectName, "-f", "docker-compose.prod-sim.yml", "up", "--no-build", "-d")

if (-not $SkipSmoke) {
  Invoke-ExternalCommand `
    -Label "Running prod-sim docker smoke..." `
    -FilePath "powershell" `
    -ArgumentList @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts/docker-prod-sim-smoke.ps1")
}
