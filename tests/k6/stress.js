// Pruebas de estrés por módulo (ISO 27002 8.6 gestión de capacidad, OWASP API4).
//
//   k6 run -e BASE_URL=http://api:8000 -e MODULE=login -e PROFILE=stress stress.js
//
// MODULE:  health | login | register | users | books | refresh | mixed
// PROFILE: load   (carga normal: 20 req/s durante 60 s)
//          stress (rampa de 10 a 200 req/s en 2 min, para encontrar el punto de quiebre)
//          spike  (5 req/s, salto a 250 req/s durante 15 s, vuelta a 5)
//          soak   (30 req/s sostenidos durante 3 min)
//
// Propiedad de seguridad que se verifica en todos los casos: la API NUNCA
// responde 5xx. Bajo saturación debe degradar con 429 o latencia, no con
// errores internos (que suelen filtrar información o dejar estados a medias).
//
// La capacidad se mide contra la API directamente (red interna, límites de
// rate limiting relajados); la protección, a través de Nginx con los límites
// reales (ver audits/stress.sh).

import http from 'k6/http';
import { check } from 'k6';
import { Counter, Trend } from 'k6/metrics';
import exec from 'k6/execution';

const BASE = __ENV.BASE_URL;
const MODULE = __ENV.MODULE || 'mixed';
const PROFILE = __ENV.PROFILE || 'load';
const USERS = parseInt(__ENV.USERS || '20', 10);
// Ojo: el código de inicialización corre por separado en cada VU, así que lo
// aleatorio (id de corrida y contraseña) se genera en setup() y viaja en `data`.
const INIT_RUN = `${Date.now().toString(36)}${Math.floor(Math.random() * 1e5).toString(36)}`;
const JSON_HEADERS = { 'Content-Type': 'application/json' };

const s2xx = new Counter('status_2xx');
const s4xx = new Counter('status_4xx');
const s429 = new Counter('status_429');
const s5xx = new Counter('status_5xx');
const sErr = new Counter('status_network_error');
const latencyOk = new Trend('latency_ok', true);

const PROFILES = {
  load: { executor: 'constant-arrival-rate', rate: 20, timeUnit: '1s', duration: '60s',
          preAllocatedVUs: 20, maxVUs: 200 },
  stress: { executor: 'ramping-arrival-rate', startRate: 10, timeUnit: '1s',
            preAllocatedVUs: 50, maxVUs: 400,
            stages: [{ target: 50, duration: '30s' }, { target: 100, duration: '30s' },
                     { target: 200, duration: '30s' }, { target: 200, duration: '30s' }] },
  spike: { executor: 'ramping-arrival-rate', startRate: 5, timeUnit: '1s',
           preAllocatedVUs: 50, maxVUs: 500,
           stages: [{ target: 5, duration: '15s' }, { target: 250, duration: '5s' },
                    { target: 250, duration: '15s' }, { target: 5, duration: '5s' },
                    { target: 5, duration: '15s' }] },
  soak: { executor: 'constant-arrival-rate', rate: 30, timeUnit: '1s', duration: '3m',
          preAllocatedVUs: 30, maxVUs: 200 },
};

export const options = {
  scenarios: { [MODULE]: PROFILES[PROFILE] },
  insecureSkipTLSVerify: true,
  setupTimeout: '180s',
  summaryTrendStats: ['avg', 'med', 'p(90)', 'p(95)', 'p(99)', 'max'],
  thresholds: {
    status_5xx: ['count==0'],           // nunca un error interno
    status_network_error: ['count==0'], // nunca una conexión caída
  },
};

function record(res) {
  if (res.status === 0) { sErr.add(1); return res; }
  if (res.status >= 500) s5xx.add(1);
  else if (res.status === 429) s429.add(1);
  else if (res.status >= 400) s4xx.add(1);
  else { s2xx.add(1); latencyOk.add(res.timings.duration); }
  return res;
}

function post(path, body, token) {
  const headers = Object.assign({}, JSON_HEADERS, token ? { Authorization: `Bearer ${token}` } : {});
  return record(http.post(`${BASE}${path}`, JSON.stringify(body), { headers, tags: { name: path } }));
}

function get(path, token, name) {
  const headers = token ? { Authorization: `Bearer ${token}` } : {};
  return record(http.get(`${BASE}${path}`, { headers, tags: { name: name || path } }));
}

// Crea USERS usuarios con un libro cada uno antes de la prueba.
export function setup() {
  if (!BASE) throw new Error('Falta BASE_URL');
  const RUN = INIT_RUN;
  const PASSWORD = `Stress-Pass-${RUN}!`;
  const users = [];
  for (let i = 0; i < USERS; i++) {
    const username = `st_${RUN}_${i}`;
    http.post(`${BASE}/users/v1/register`,
      JSON.stringify({ username, email: `${username}@example.com`, password: PASSWORD }),
      { headers: JSON_HEADERS });
    const login = http.post(`${BASE}/users/v1/login`, JSON.stringify({ username, password: PASSWORD }),
      { headers: JSON_HEADERS });
    const body = login.status === 200 ? login.json() : {};
    if (!body.auth_token) throw new Error(`setup: login de ${username} -> ${login.status}`);
    http.post(`${BASE}/books/v1`, JSON.stringify({ book_title: `libro-${i}`, secret: `secreto-${i}` }),
      { headers: Object.assign({ Authorization: `Bearer ${body.auth_token}` }, JSON_HEADERS) });
    users.push({ username, token: body.auth_token, refresh: body.refresh_token, book: `libro-${i}` });
  }
  return { users, run: RUN, password: PASSWORD };
}

// Cadena de refresh propia de cada VU (las rotaciones son secuenciales por VU).
const myRefresh = {};

const MODULES = {
  health: () => get('/health'),

  login: (u, d) => {
    const r = post('/users/v1/login', { username: u.username, password: d.password });
    check(r, { 'login sin 5xx': (x) => x.status < 500 });
  },

  register: (u, d) => {
    const name = `rg_${d.run}_${exec.scenario.iterationInTest}`;
    const r = post('/users/v1/register', { username: name, email: `${name}@example.com`, password: d.password });
    check(r, { 'registro 200 o 409/429': (x) => [200, 409, 429].includes(x.status) });
  },

  users: (u) => {
    get('/users/v1?page=1&size=20', u.token, '/users/v1');
    get(`/users/v1/${u.username}`, u.token, '/users/v1/{username}');
  },

  books: (u, d) => {
    get('/books/v1', u.token);
    const r = get(`/books/v1/${u.book}`, u.token, '/books/v1/{title}');
    check(r, { 'lee su propio libro': (x) => x.status === 200 || x.status === 429 });
    if (exec.scenario.iterationInTest % 10 === 0) {
      post('/books/v1', { book_title: `b-${d.run}-${exec.scenario.iterationInTest}`, secret: 's' }, u.token);
    }
  },

  refresh: (u, d) => {
    const vu = exec.vu.idInTest;
    const token = myRefresh[vu] || (() => {
      const r = post('/users/v1/login', { username: u.username, password: d.password });
      return r.status === 200 ? r.json().refresh_token : null;
    })();
    if (!token) return;
    const r = post('/auth/refresh', { refresh_token: token });
    if (r.status === 200) myRefresh[vu] = r.json().refresh_token;
    else delete myRefresh[vu];
  },

  mixed: (u, d) => {
    const n = exec.scenario.iterationInTest % 20;
    if (n === 0) MODULES.login(u, d);
    else if (n < 8) MODULES.books(u, d);
    else if (n < 14) MODULES.users(u);
    else if (n < 18) get('/me', u.token);
    else get('/health');
  },
};

export default function (data) {
  const u = data.users[exec.scenario.iterationInTest % data.users.length];
  MODULES[MODULE](u, data);
}

export function handleSummary(data) {
  const m = data.metrics;
  const v = (name, key) => (m[name] && m[name].values[key] !== undefined ? m[name].values[key] : 0);
  const summary = {
    module: MODULE,
    profile: PROFILE,
    target: BASE,
    requests: v('http_reqs', 'count'),
    rps: Math.round(v('http_reqs', 'rate') * 10) / 10,
    dropped_iterations: v('dropped_iterations', 'count'),
    status: { '2xx': v('status_2xx', 'count'), '4xx': v('status_4xx', 'count'),
              '429': v('status_429', 'count'), '5xx': v('status_5xx', 'count'),
              network_error: v('status_network_error', 'count') },
    latency_ms_all: { p50: v('http_req_duration', 'med'), p95: v('http_req_duration', 'p(95)'),
                      p99: v('http_req_duration', 'p(99)'), max: v('http_req_duration', 'max') },
    latency_ms_2xx: { p50: v('latency_ok', 'med'), p95: v('latency_ok', 'p(95)'), p99: v('latency_ok', 'p(99)') },
    thresholds_ok: Object.values(m).every((x) => !x.thresholds || Object.values(x.thresholds).every((t) => t.ok)),
  };
  const out = __ENV.SUMMARY || `/out/${MODULE}-${PROFILE}.json`;
  return { [out]: JSON.stringify(summary, null, 2) + '\n', stdout: JSON.stringify(summary) + '\n' };
}
