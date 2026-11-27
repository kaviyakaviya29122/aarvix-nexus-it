# Creates .env with strong random secrets.
# Usage:  powershell -ExecutionPolicy Bypass -File make-env.ps1 -Email boss@company.com -HostName 10.20.83.100
param(
  [Parameter(Mandatory=$true)][string]$Email,
  [Parameter(Mandatory=$true)][string]$HostName   # the server PC's fixed IP address (or office hostname)
)
$ErrorActionPreference = "Stop"
if (Test-Path ".env") { Write-Host ".env already exists. Delete it first if you really want new secrets." -ForegroundColor Red; exit 1 }

$alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789".ToCharArray()   # 56 characters
$rng = New-Object System.Security.Cryptography.RNGCryptoServiceProvider
function New-Secret([int]$len) {
  $out = New-Object System.Text.StringBuilder
  $buf = New-Object byte[] 64
  while ($out.Length -lt $len) {
    $rng.GetBytes($buf)
    foreach ($b in $buf) {
      if ($b -lt 224 -and $out.Length -lt $len) { [void]$out.Append($alphabet[$b % 56]) }
    }
  }
  $out.ToString()
}

$adminPw = New-Secret 16
$text = @"
POSTGRES_PASSWORD=$(New-Secret 32)
JWT_SECRET=$(New-Secret 64)
SUPER_ADMIN_EMAIL=$Email
SUPER_ADMIN_PASSWORD=$adminPw
NEXUS_HOST=$HostName
"@
[System.IO.File]::WriteAllText((Join-Path (Get-Location) ".env"), $text)

Write-Host ""
Write-Host "Created .env" -ForegroundColor Green
Write-Host "Super admin sign-in:  $Email"
Write-Host "Super admin password: $adminPw"
Write-Host "Write this password down now. It is not shown again." -ForegroundColor Yellow
