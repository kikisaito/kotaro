#!/usr/bin/env bash
# Genera un certificado autofirmado para https://localhost:8443 (Fase 3).
#
#   bash nginx/gen-dev-cert.sh            # 365 días (desarrollo local)
#   bash nginx/gen-dev-cert.sh 1          # 1 día (CI)
#
# Los archivos quedan en nginx/certs/ y git los ignora: nunca se suben.
# Si tienes mkcert, puedes usarlo en su lugar para que el navegador confíe
# en el certificado:  mkcert -cert-file nginx/certs/localhost.pem \
#                            -key-file nginx/certs/localhost-key.pem localhost 127.0.0.1
set -euo pipefail

DAYS="${1:-365}"
DIR="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$DIR"

# Rutas relativas: con MSYS_NO_PATHCONV, el openssl nativo de Windows no
# entendería rutas absolutas estilo /c/Users/...
cd "$DIR"

# Configuración mínima propia: no depende de OPENSSL_CONF del sistema (en
# Windows a veces apunta a un archivo que ya no existe).
printf '%s\n' '[req]' 'distinguished_name = dn' '[dn]' > openssl-req.cnf
export OPENSSL_CONF=openssl-req.cnf
trap 'rm -f openssl-req.cnf' EXIT

# MSYS_NO_PATHCONV evita que Git Bash en Windows convierta "/CN=..." en una ruta.
MSYS_NO_PATHCONV=1 openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
  -nodes -days "$DAYS" \
  -subj "/CN=localhost/O=kotaro (desarrollo)" \
  -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
  -addext "keyUsage=digitalSignature" \
  -addext "extendedKeyUsage=serverAuth" \
  -keyout localhost-key.pem \
  -out localhost.pem

# El contenedor de Nginx corre sin privilegios (uid 101) y necesita leerla.
chmod 644 localhost.pem localhost-key.pem
echo "Certificado generado en $DIR (válido $DAYS días):"
openssl x509 -in localhost.pem -noout -subject -enddate -ext subjectAltName
