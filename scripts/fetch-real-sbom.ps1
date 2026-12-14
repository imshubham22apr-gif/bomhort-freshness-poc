# Reproducible script to fetch a real Apache-2.0 CycloneDX npm SBOM sample
# Source: https://github.com/CycloneDX/bom-examples/tree/master/SBOM/juice-shop/v11.1.2 (Apache-2.0 license)
param(
    [string]$OutPath = "testdata/real-npm-juice-shop.cdx.json"
)

$ErrorActionPreference = "Stop"
$url = "https://raw.githubusercontent.com/CycloneDX/bom-examples/master/SBOM/juice-shop/v11.1.2/bom.json"
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $OutPath) | Out-Null
Invoke-WebRequest -Uri $url -OutFile $OutPath
$hash = (Get-FileHash -Path $OutPath -Algorithm SHA256).Hash
Write-Host "Downloaded $OutPath"
Write-Host "SHA256: $hash"
