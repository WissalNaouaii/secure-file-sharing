#!/usr/bin/env bash
# Certificat TLS du serveur (HTTPS local) : demande CSR puis signature par l'AC.
# Usage : ./pki/issue_server_cert.sh      (après ./pki/init_ca.sh)
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p issued
umask 077

openssl ecparam -name prime256v1 -genkey -noout -out issued/server.key.pem
openssl req -new -key issued/server.key.pem \
  -subj "/O=SecureShare/CN=localhost" -out issued/server.csr.pem

cat > issued/server.ext <<EXT
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyAgreement
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,IP:127.0.0.1
EXT

openssl x509 -req -sha256 -days 365 -in issued/server.csr.pem \
  -CA ca/ca.cert.pem -CAkey ca/ca.key.pem -CAcreateserial \
  -extfile issued/server.ext -out issued/server.cert.pem

openssl verify -CAfile ca/ca.cert.pem issued/server.cert.pem
