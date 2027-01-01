# Package only the Windows client binaries. Keep the signing key in the user's
# Personal store. Never install this test certificate as a trusted authority.
[CmdletBinding()]
param(
    [string]$OutputDirectory
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if (!$OutputDirectory) { $OutputDirectory = Join-Path $root 'downloads\windows' }
$publisher = 'Outbound Relays'
$label = 'Outbound Relays client preview signing'
$names = @('outbound-client.exe', 'outbound-agent.exe')

Push-Location $root
try {
    & cargo build --release --locked -p outbound-client --bin outbound-client --bin outbound-agent
    if ($LASTEXITCODE) { throw 'Windows client build failed' }
    $metadata = & cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE -or !$metadata.target_directory) { throw 'Cannot locate Cargo outputs' }
    $release = Join-Path $metadata.target_directory 'release'
    $output = (New-Item -ItemType Directory -Force -Path $OutputDirectory).FullName
    if ($output -eq $release) { throw 'Package outside the Cargo build directory' }

    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
        Where-Object {
            $_.Subject -eq "CN=$publisher" -and $_.Issuer -eq $_.Subject -and
            $_.FriendlyName -eq $label -and $_.HasPrivateKey -and
            $_.NotBefore -le (Get-Date) -and $_.NotAfter -gt (Get-Date).AddDays(30)
        } | Sort-Object NotAfter -Descending | Select-Object -First 1
    if (!$cert) {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject "CN=$publisher" `
            -FriendlyName $label -CertStoreLocation Cert:\CurrentUser\My `
            -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -KeyExportPolicy NonExportable `
            -Provider 'Microsoft Software Key Storage Provider' -NotAfter (Get-Date).AddYears(2)
    }
    Write-Host "Self-signing as $publisher ($($cert.Thumbprint)). Windows does not trust this certificate by default."
    $stage = New-Item -ItemType Directory -Path (Join-Path $output ([guid]::NewGuid().ToString()))
    try {
        foreach ($name in $names) {
            $file = Join-Path $stage.FullName $name
            Copy-Item -LiteralPath (Join-Path $release $name) -Destination $file
            if ((Get-Item -LiteralPath $file).VersionInfo.CompanyName -ne $publisher) {
                throw "Missing publisher metadata in $name"
            }
            if ((Get-AuthenticodeSignature -LiteralPath $file).Status -ne 'NotSigned') {
                throw "Refusing to replace an existing signature on $name"
            }
            Set-AuthenticodeSignature -LiteralPath $file -Certificate $cert -HashAlgorithm SHA256 -IncludeChain Signer | Out-Null
            $signed = Get-AuthenticodeSignature -LiteralPath $file
            # CERT_E_UNTRUSTEDROOT is expected on machines that don't trust this self-signed cert.
            $unknownRoot = [ComponentModel.Win32Exception]::new(0x800B0109).Message
            if ($signed.SignerCertificate.Thumbprint -ne $cert.Thumbprint -or
                ($signed.Status -ne 'Valid' -and
                 $signed.StatusMessage.Trim().TrimEnd('.') -ne $unknownRoot.Trim().TrimEnd('.'))) {
                throw "Signature check failed for $name ($($signed.StatusMessage))"
            }
            Write-Host "$name - $($signed.StatusMessage)"
        }
        foreach ($name in $names) {
            Copy-Item -LiteralPath (Join-Path $stage.FullName $name) -Destination $output -Force
        }
    } finally {
        foreach ($name in $names) {
            $file = Join-Path $stage.FullName $name
            if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file }
        }
        Remove-Item -LiteralPath $stage.FullName
    }
} finally {
    Pop-Location
}
