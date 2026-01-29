#!/bin/bash
# generate-certs.sh
# Generate self-signed TLS certificates for development

set -e

CERT_DIR="certs"
DAYS=365
KEY_SIZE=2048

# Create certs directory
mkdir -p "$CERT_DIR"

# Check if openssl is available
if ! command -v openssl &> /dev/null; then
    echo "Error: openssl is required but not installed."
    exit 1
fi

# Generate private key
echo "Generating private key..."
openssl genrsa -out "$CERT_DIR/server.key" $KEY_SIZE

# Generate self-signed certificate
echo "Generating self-signed certificate..."
openssl req -new -x509 \
    -key "$CERT_DIR/server.key" \
    -out "$CERT_DIR/server.crt" \
    -days $DAYS \
    -subj "/C=US/ST=State/L=City/O=Organization/CN=localhost" \
    -addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

# Set permissions
chmod 600 "$CERT_DIR/server.key"
chmod 644 "$CERT_DIR/server.crt"

echo ""
echo "✓ Certificates generated in $CERT_DIR/"
echo "  - server.key (private key - keep secure!)"
echo "  - server.crt (certificate)"
echo ""
echo "For production, use certificates from a real CA (Let's Encrypt, etc.)"
