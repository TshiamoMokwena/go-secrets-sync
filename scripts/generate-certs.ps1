# generate-certs.ps1
# Generate self-signed TLS certificates for development (Windows PowerShell)

$CertDir = "certs"
$Days = 365

# Create certs directory
New-Item -ItemType Directory -Force -Path $CertDir | Out-Null

# Generate self-signed certificate
$cert = New-SelfSignedCertificate `
    -DnsName "localhost", "127.0.0.1" `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -NotAfter (Get-Date).AddDays($Days) `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -KeyUsage DigitalSignature, KeyEncipherment `
    -FriendlyName "Secrets Manager Development"

# Export certificate
$certPath = "$CertDir\server.crt"
$keyPath = "$CertDir\server.key"

# Export certificate to PEM
$certBytes = $cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
$certBase64 = [System.Convert]::ToBase64String($certBytes)
$certPem = "-----BEGIN CERTIFICATE-----`n"
for ($i = 0; $i -lt $certBase64.Length; $i += 64) {
    $certPem += $certBase64.Substring($i, [Math]::Min(64, $certBase64.Length - $i)) + "`n"
}
$certPem += "-----END CERTIFICATE-----"
$certPem | Out-File -FilePath $certPath -Encoding ASCII -NoNewline

# Export private key (requires password)
$password = ConvertTo-SecureString -String "temppassword" -Force -AsPlainText
$pfxPath = "$CertDir\temp.pfx"
Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $password | Out-Null

# Use openssl to extract private key if available
if (Get-Command openssl -ErrorAction SilentlyContinue) {
    openssl pkcs12 -in $pfxPath -nocerts -out $keyPath -passin pass:temppassword -passout pass:
    # Remove password from key
    openssl rsa -in $keyPath -out $keyPath
    Remove-Item $pfxPath
} else {
    Write-Warning "OpenSSL not found. Please install OpenSSL and run:"
    Write-Warning "  openssl pkcs12 -in $pfxPath -nocerts -out $keyPath -passin pass:temppassword -nodes"
}

# Remove from certificate store
Remove-Item -Path "Cert:\CurrentUser\My\$($cert.Thumbprint)"

Write-Host ""
Write-Host "Certificates generated in $CertDir/" -ForegroundColor Green
Write-Host "  - server.crt (certificate)"
Write-Host "  - server.key (private key)"
Write-Host ""
Write-Host "For production, use certificates from a real CA (Let's Encrypt, etc.)" -ForegroundColor Yellow
