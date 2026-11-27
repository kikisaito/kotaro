// Fuerza bruta contra el login (pasos 2.12 y 4.1/4.2).
//
// Hace ATTEMPTS intentos seguidos con contraseñas incorrectas contra USERNAME
// y reporta cuántos acepta la API antes de responder 429. El mismo script
// corre contra VAmPI (el "antes") y contra la versión endurecida (el
// "después"); solo cambia BASE_URL.
//
//   VAmPI:      k6 run -e BASE_URL=http://localhost:5000 -e USERNAME=name1 login_bruteforce.js
//   Endurecida: k6 run -e BASE_URL=https://localhost:8443 -e USERNAME=alice login_bruteforce.js
//
// Variables:
//   BASE_URL   URL base de la API (obligatoria)
//   USERNAME   usuario atacado (por defecto alice)
//   ATTEMPTS   intentos (por defecto 20)
//   SPOOF_IP   si es "1", manda una X-Forwarded-For distinta en cada intento
//              (simula a un atacante que rota IPs; detrás de Nginx no tiene
//              efecto porque Nginx sobrescribe la cabecera)
//   SUMMARY    ruta del JSON de resultados (por defecto bruteforce-summary.json)

import http from 'k6/http';
import { Counter } from 'k6/metrics';

const BASE_URL = __ENV.BASE_URL;
const USERNAME = __ENV.USERNAME || 'alice';
const ATTEMPTS = parseInt(__ENV.ATTEMPTS || '20', 10);
const SPOOF_IP = __ENV.SPOOF_IP === '1';

const accepted = new Counter('login_attempts_processed');   // 401/200: la API evaluó la contraseña
const throttled = new Counter('login_attempts_throttled');  // 429: frenado

export const options = {
  vus: 1,
  iterations: 1,
  insecureSkipTLSVerify: true, // certificado local de mkcert / autofirmado en CI
  thresholds: {},
};

export default function () {
  if (!BASE_URL) {
    throw new Error('Falta BASE_URL');
  }
  const statuses = [];
  let first429 = null;

  for (let i = 1; i <= ATTEMPTS; i++) {
    const headers = { 'Content-Type': 'application/json' };
    if (SPOOF_IP) {
      headers['X-Forwarded-For'] = `203.0.113.${i % 250 + 1}`;
    }
    const res = http.post(
      `${BASE_URL}/users/v1/login`,
      JSON.stringify({ username: USERNAME, password: `incorrecta-${i}-xxxxxx` }),
      { headers, tags: { attempt: String(i) } },
    );
    statuses.push(res.status);
    if (res.status === 429) {
      throttled.add(1);
      if (first429 === null) first429 = i;
    } else {
      accepted.add(1);
    }
  }

  const processedBefore429 = first429 === null ? ATTEMPTS : first429 - 1;
  console.log(`BASE_URL=${BASE_URL} usuario=${USERNAME} intentos=${ATTEMPTS} spoof_ip=${SPOOF_IP}`);
  console.log(`códigos: ${statuses.join(',')}`);
  console.log(first429 === null
    ? `RESULTADO: ningún 429; la API evaluó los ${ATTEMPTS} intentos`
    : `RESULTADO: primer 429 en el intento ${first429}; evaluó ${processedBefore429} intentos antes de frenar`);
}

export function handleSummary(data) {
  const out = __ENV.SUMMARY || 'bruteforce-summary.json';
  const m = data.metrics;
  const summary = {
    base_url: BASE_URL,
    username: USERNAME,
    attempts: ATTEMPTS,
    spoof_ip: SPOOF_IP,
    processed: m.login_attempts_processed ? m.login_attempts_processed.values.count : 0,
    throttled: m.login_attempts_throttled ? m.login_attempts_throttled.values.count : 0,
  };
  return { [out]: JSON.stringify(summary, null, 2) + '\n', stdout: JSON.stringify(summary) + '\n' };
}
