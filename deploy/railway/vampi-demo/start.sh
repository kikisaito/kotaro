#!/bin/sh
# VAmPI en 127.0.0.1:5000 (solo dentro del contenedor) y el proxy en el puerto público ($PORT).
cd /vampi
python app.py &
# Espera a VAmPI y carga sus datos de ejemplo (name1/pass1, name2/pass2 y sus libros).
for i in $(seq 1 60); do
  if python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/createdb', timeout=2)" 2>/dev/null; then
    echo "VAmPI listo y con datos de ejemplo"
    break
  fi
  sleep 1
done
exec python /kotaro/proxy.py
