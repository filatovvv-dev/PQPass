<#
.SYNOPSIS
    Signs a PQPass .msix with a self-signed development certificate (CN=PQPassDev).

.DESCRIPTION
    Windows does not install an unsigned .msix. For local testing this script creates a self-signed
    certificate (if the .pfx does not exist yet) and signs the package with it. The certificate subject must
    equal the Publisher in Package.appxmanifest ("CN=PQPassDev").

    This is for development only. Never commit the .pfx, and do not reuse the default password.

.PARAMETER MsixPath
    The package to sign. It is signed in place.

.PARAMETER CertPath
    The .pfx file. It is created when it does not exist. A .cer with the public part is written next to it.

.PARAMETER CertPassword
    The password of the .pfx. The default is a well-known development value.

.EXAMPLE
    .\tools\sign-msix.ps1 -MsixPath .\PQPass.Package_1.0.0.0_x64.msix
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $MsixPath,

    [string] $CertPath = ".\PQPassDev.pfx",

    [string] $CertPassword = "PQPassDev"
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $MsixPath)) {
    throw "Package file not found: $MsixPath"
}

$securePassword = ConvertTo-SecureString -String $CertPassword -AsPlainText -Force
$cerPath = [System.IO.Path]::ChangeExtension($CertPath, ".cer")

# 1. The certificate: create it once, then reuse the .pfx.
#    CodeSigningCert adds the Code Signing EKU automatically, so it works on Windows PowerShell 5.1,
#    where "-Type Custom -TextExtension" can fail with CRYPT_E_UNKNOWN_ALGO.
if (-not (Test-Path -LiteralPath $CertPath)) {
    Write-Host "Creating self-signed certificate CN=PQPassDev..."
    $cert = New-SelfSignedCertificate `
        -Type CodeSigningCert `
        -Subject "CN=PQPassDev" `
        -KeyUsage DigitalSignature `
        -KeyAlgorithm RSA `
        -KeyLength 2048 `
        -FriendlyName "PQPass Dev" `
        -CertStoreLocation "Cert:\CurrentUser\My"

    try {
        Export-PfxCertificate -Cert $cert -FilePath $CertPath -Password $securePassword | Out-Null
        Export-Certificate -Cert $cert -FilePath $cerPath | Out-Null
    }
    finally {
        # The key now lives in the .pfx; do not leave a signing key behind in the user's certificate store.
        Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -ErrorAction SilentlyContinue
    }
}
elseif (-not (Test-Path -LiteralPath $cerPath)) {
    $existing = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(
        (Resolve-Path -LiteralPath $CertPath).Path, $securePassword)
    Export-Certificate -Cert $existing -FilePath $cerPath | Out-Null
}

# 2. signtool.exe: from PATH, otherwise from the newest Windows SDK.
$signtool = $null
$command = Get-Command signtool.exe -ErrorAction SilentlyContinue
if ($command) {
    $signtool = $command.Source
}
else {
    $candidate = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending |
        Select-Object -First 1
    if ($candidate) {
        $signtool = $candidate.FullName
    }
}

if (-not $signtool) {
    throw "signtool.exe not found. Install Windows SDK (component 'Signing Tools for Desktop Apps') or Visual Studio."
}

# 3. Sign.
Write-Host "Signing $MsixPath ..."
& $signtool sign /fd SHA256 /f $CertPath /p $CertPassword $MsixPath
if ($LASTEXITCODE -ne 0) {
    throw "signtool failed with exit code $LASTEXITCODE"
}

# 4. What to do next.
$cerFull = (Resolve-Path -LiteralPath $cerPath).Path
Write-Host ""
Write-Host "Success: package signed." -ForegroundColor Green
Write-Host "Certificate (public part only): $cerFull"
Write-Host ""
Write-Host "Next step: import the .cer into 'Trusted People' on the local machine (certlm.msc, requires admin rights),"
Write-Host "then install the .msix by double-clicking it. See tools\README.md for details."
