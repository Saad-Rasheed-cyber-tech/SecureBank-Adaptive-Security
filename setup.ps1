# One-time (and repeatable) setup: virtual environment, packages, .env and a development admin.
$ErrorActionPreference = "Continue"
Set-Location $PSScriptRoot

# 1. Python 3.12 (3.11 / 3.13 as fallbacks)
$py = $null
foreach ($v in @("3.12", "3.11", "3.13")) {
    & py "-$v" -c "import sys" 2>$null
    if ($LASTEXITCODE -eq 0) { $py = $v; break }
}
if (-not $py) { Write-Host "Python 3.12 was not found. Install it from python.org (tick 'Add python.exe to PATH')." -ForegroundColor Red; exit 1 }

# 2. Virtual environment
if (-not (Test-Path ".venv\Scripts\python.exe")) {
    Write-Host "Creating virtual environment with Python $py ..."
    & py "-$py" -m venv .venv
    if ($LASTEXITCODE -ne 0) { Write-Host "Could not create the virtual environment." -ForegroundColor Red; exit 1 }
}
$venvPy = Join-Path $PSScriptRoot ".venv\Scripts\python.exe"

# 3. Packages (only when requirements.txt changed)
$stampFile = Join-Path $PSScriptRoot ".venv\.req_hash"
$hash = (Get-FileHash "requirements.txt" -Algorithm SHA256).Hash
if (-not (Test-Path $stampFile) -or (Get-Content $stampFile -Raw).Trim() -ne $hash) {
    Write-Host "Installing packages (the first time takes several minutes) ..."
    & $venvPy -m pip install --upgrade pip
    & $venvPy -m pip install -r requirements.txt
    if ($LASTEXITCODE -ne 0) { Write-Host "Package installation failed. Scroll up for the error and send it to your helper." -ForegroundColor Red; exit 1 }
    Set-Content -Path $stampFile -Value $hash
}

# 4. .env with random secrets (never overwritten)
function New-RandomText([int]$length, [string]$alphabet) {
    $bytes = New-Object byte[] $length
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    -join ($bytes | ForEach-Object { $alphabet[$_ % $alphabet.Length] })
}
if (-not (Test-Path ".env")) {
    $secret = New-RandomText 64 "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    $kek = New-RandomText 64 "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    $adminPw = New-RandomText 16 "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    $text = @"
SECRET_KEY=$secret
KEK_SECRET=$kek
ALLOW_TEST_DEPOSITS=true
OTP_DELIVERY=dev_inbox
OTP_TTL_SECONDS=15
MFA_ON_LOGIN=true
DEV_ADMIN_USERNAME=admin
DEV_ADMIN_EMAIL=admin@quantumshield.local
DEV_ADMIN_PASSWORD=$adminPw
"@
    [System.IO.File]::WriteAllText((Join-Path $PSScriptRoot ".env"), $text)
    Write-Host ""
    Write-Host "Created .env. Administrator login for this computer only:" -ForegroundColor Green
    Write-Host "   username: admin"
    Write-Host "   email:    admin@quantumshield.local"
    Write-Host "   password: $adminPw"
    Write-Host "(It is also stored in the .env file. Do not share that file.)"
}
Write-Host "Setup finished." -ForegroundColor Green
exit 0
