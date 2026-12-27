param(
    [string]$Arch = "amd64",
    [string]$SSHHost = ""
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "==> 1. Building Vue 3 frontend..." -ForegroundColor Cyan
Push-Location "$Root\web"
try {
    npm ci --no-audit --no-fund
    if ($LASTEXITCODE -ne 0) { throw "Dependency install failed" }
    npm run build
    if ($LASTEXITCODE -ne 0) { throw "Frontend build failed" }
} finally {
    Pop-Location
}

Write-Host "==> 2. Cross-compiling pure-Go linux/$Arch binary..." -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path "$Root\dist" | Out-Null

$goBin = Get-Command go -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source
if ($goBin) {
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    $env:GOARCH = $Arch
    & $goBin build -mod=readonly -trimpath -ldflags="-s -w" -o "$Root\dist\nginx-pulse-linux-$Arch" ./cmd/nginx-pulse
} else {
    docker run --rm `
        -v "${Root}:/src" `
        -w /src `
        -e CGO_ENABLED=0 `
        -e GOOS=linux `
        -e GOARCH=$Arch `
        golang:1.23-alpine sh -c "go build -mod=readonly -trimpath -ldflags='-s -w' -o /src/dist/nginx-pulse-linux-$Arch ./cmd/nginx-pulse"
}
if ($LASTEXITCODE -ne 0) { throw "Linux build failed" }

Write-Host "==> Built: $Root\dist\nginx-pulse-linux-$Arch" -ForegroundColor Green

if ($SSHHost -ne "") {
    Write-Host "==> 3. Deploying binary to $SSHHost..." -ForegroundColor Cyan
    ssh $SSHHost "mkdir -p /opt/nginx-pulse/data"
    if ($LASTEXITCODE -ne 0) { throw "SSH preparation failed" }
    scp "$Root\dist\nginx-pulse-linux-$Arch" "${SSHHost}:/opt/nginx-pulse/nginx-pulse.new"
    if ($LASTEXITCODE -ne 0) { throw "Upload failed" }
    ssh $SSHHost "chmod +x /opt/nginx-pulse/nginx-pulse.new && mv /opt/nginx-pulse/nginx-pulse.new /opt/nginx-pulse/nginx-pulse && systemctl restart nginx-pulse && systemctl status nginx-pulse --no-pager -l"
    if ($LASTEXITCODE -ne 0) { throw "Service deployment failed" }
}
