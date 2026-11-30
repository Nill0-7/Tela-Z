// TelaZ: salas LiveKit com sessão própria por nome de usuário, sem autenticação externa.
// Configure os segredos somente por variáveis de ambiente.
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const E = process.env;
const PORT = Number(E.PORT || 3000);
const KEY = E.LIVEKIT_API_KEY;
const SECRET = E.LIVEKIT_API_SECRET;
const WS = E.LIVEKIT_URL || '';
const SESSION_SECRET = E.SESSION_SECRET || SECRET || '';
const HOURS = Math.max(1, Number(E.ROOM_HOURS || 12));
const MAX_ROOMS = Math.max(1, Number(E.MAX_ROOMS || 30));
const MAX_MEMBERS = Math.max(2, Number(E.MAX_MEMBERS || 25));
const MAX_PER_USER = Math.max(1, Number(E.MAX_ROOMS_PER_USER || 3));
const SESSION_MS = 7 * 864e5;

if (!KEY || !SECRET || !WS) console.warn('Faltam LIVEKIT_URL, LIVEKIT_API_KEY ou LIVEKIT_API_SECRET.');
if (!E.SESSION_SECRET) console.warn('SESSION_SECRET não definido: a assinatura das sessões usará LIVEKIT_API_SECRET. Configure uma chave própria em produção.');

const b64 = value => Buffer.from(typeof value === 'string' ? value : JSON.stringify(value)).toString('base64url');

function liveKitToken(grant, name, id) {
  if (!KEY || !SECRET) throw new Error('O serviço de transmissão não foi configurado no servidor.');
  const now = Math.floor(Date.now() / 1000);
  const header = b64({ alg: 'HS256', typ: 'JWT' });
  const payload = b64({
    iss: KEY,
    sub: `${id || name}-${crypto.randomBytes(3).toString('hex')}`,
    name,
    nbf: now,
    exp: now + 6 * 3600,
    video: grant
  });
  return `${header}.${payload}.${crypto.createHmac('sha256', SECRET).update(`${header}.${payload}`).digest('base64url')}`;
}

const sessionMac = payload => crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
const packSession = data => {
  if (!SESSION_SECRET) throw new Error('A assinatura de sessão não está configurada.');
  const payload = b64(data);
  return `${payload}.${sessionMac(payload)}`;
};
function unpackSession(token) {
  const [payload, signature] = String(token || '').split('.');
  if (!payload || !signature || !SESSION_SECRET) return null;
  const actual = Buffer.from(signature);
  const expected = Buffer.from(sessionMac(payload));
  if (actual.length !== expected.length || !crypto.timingSafeEqual(actual, expected)) return null;
  try {
    const session = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return session.exp > Date.now() ? session : null;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  return Object.fromEntries((req.headers.cookie || '').split(/;\s*/).filter(Boolean).map(part => {
    const index = part.indexOf('=');
    return [part.slice(0, index), part.slice(index + 1)];
  }));
}
const sessionOf = req => unpackSession(parseCookies(req).tz_sess);
const secureRequest = req => req.socket.encrypted || String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim() === 'https';
function sessionCookie(value, age, secure) {
  return `tz_sess=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${age}${secure ? '; Secure' : ''}`;
}

const rooms = new Map();
const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
function createRoom(owner) {
  sweepExpiredRooms();
  if (rooms.size >= MAX_ROOMS) throw new Error('Há salas demais abertas agora. Tente de novo em alguns minutos.');
  if ([...rooms.values()].filter(room => room.owner === owner).length >= MAX_PER_USER) throw new Error('Você já tem salas abertas demais. Encerre uma antes de criar outra.');
  let code;
  do {
    code = Array.from(crypto.randomBytes(8), byte => ALPHABET[byte % ALPHABET.length]).join('');
  } while (rooms.has(code));
  rooms.set(code, { owner, expires: Date.now() + HOURS * 3600e3, members: new Map() });
  return code;
}

function closeRoom(code) {
  if (!rooms.has(code)) return;
  rooms.delete(code);
  if (!WS || !KEY || !SECRET) return;
  fetch(`${WS.replace(/^ws/, 'http')}/twirp/livekit.RoomService/DeleteRoom`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${liveKitToken({ roomCreate: true, roomAdmin: true, room: code }, 'servidor')}`
    },
    body: JSON.stringify({ room: code })
  }).catch(error => console.warn('Não consegui fechar a sala no LiveKit:', error.message));
}
// Quantas pessoas estão de fato na sala agora (consulta o LiveKit). Devolve null se não conseguir saber.
async function liveCount(code) {
  try {
    const response = await fetch(`${WS.replace(/^ws/, 'http')}/twirp/livekit.RoomService/ListParticipants`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${liveKitToken({ roomAdmin: true, room: code }, 'servidor')}` },
      body: JSON.stringify({ room: code })
    });
    return response.ok ? ((await response.json()).participants || []).length : null;
  } catch { return null; }
}
function sweepExpiredRooms() {
  for (const [code, room] of rooms) {
    if (room.expires < Date.now()) closeRoom(code);
  }
}
setInterval(sweepExpiredRooms, 10 * 60e3).unref();

const loginAttempts = new Map();
function rateLimited(req) {
  const ip = String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
  const cutoff = Date.now() - 60e3;
  const attempts = (loginAttempts.get(ip) || []).filter(timestamp => timestamp > cutoff);
  attempts.push(Date.now());
  loginAttempts.set(ip, attempts);
  if (loginAttempts.size > 5000) loginAttempts.clear();
  return attempts.length > 20;
}

async function readJson(req, maxBytes = 16 * 1024) {
  let body = '';
  for await (const chunk of req) {
    body += chunk;
    if (Buffer.byteLength(body) > maxBytes) throw Object.assign(new Error('Requisição muito grande.'), { status: 413 });
  }
  try {
    return JSON.parse(body || '{}');
  } catch {
    throw Object.assign(new Error('O conteúdo enviado não é um JSON válido.'), { status: 400 });
  }
}

function normalizeName(value) {
  return String(value || '')
    .normalize('NFC')
    .replace(/[^\p{L}\p{N} _.-]/gu, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 30);
}

const sendJson = (res, status, data, headers = {}) => {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers });
  res.end(JSON.stringify(data));
};
const sendPage = (res, file) => fs.readFile(path.join(__dirname, 'public', file), (error, data) => {
  if (error) {
    res.writeHead(500, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end(`Arquivo public/${file} não encontrado.`);
  }
  res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.end(data);
});
const cleanRoomCode = value => String(value || '').replace(/[^\w-]/g, '').slice(0, 40).toLowerCase();

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const route = url.pathname;
  const isPost = req.method === 'POST';
  const session = sessionOf(req);

  if (route === '/health' && req.method === 'GET') {
    return sendJson(res, 200, { ok: true, livekitConfigured: Boolean(KEY && SECRET && WS) });
  }

  // Cria uma identidade de visitante própria do TelaZ. Não depende de conta externa.
  if (route === '/session' && isPost) {
    if (rateLimited(req)) return sendJson(res, 429, { error: 'Muitas tentativas. Aguarde um minuto e tente novamente.' });
    try {
      const body = await readJson(req);
      const name = normalizeName(body.name);
      if (name.length < 2) return sendJson(res, 400, { error: 'Escolha um nome com pelo menos 2 caracteres.' });
      const visitor = { id: crypto.randomBytes(18).toString('hex'), name, exp: Date.now() + SESSION_MS };
      const token = packSession(visitor);
      return sendJson(res, 200, { id: visitor.id, name: visitor.name }, {
        'Set-Cookie': sessionCookie(token, SESSION_MS / 1000, secureRequest(req))
      });
    } catch (error) {
      return sendJson(res, error.status || 500, { error: error.message || 'Não foi possível iniciar sua sessão.' });
    }
  }

  if (route === '/me' && req.method === 'GET') {
    return session
      ? sendJson(res, 200, { id: session.id, name: session.name })
      : sendJson(res, 401, { error: 'Sessão de visitante não encontrada.' });
  }

  if (route === '/logout' && isPost) {
    return sendJson(res, 200, {}, { 'Set-Cookie': sessionCookie('', 0, secureRequest(req)) });
  }

  if (route === '/room' || route === '/room/end' || route === '/token') {
    if (!session) return sendJson(res, 401, { error: 'Informe seu nome para entrar no TelaZ.' });

    if (route === '/room' && isPost) {
      try {
        return sendJson(res, 200, { code: createRoom(session.id) });
      } catch (error) {
        return sendJson(res, 429, { error: error.message });
      }
    }

    const code = cleanRoomCode(url.searchParams.get('code') || url.searchParams.get('room'));
    const room = rooms.get(code);

    if (route === '/room/end' && isPost) {
      if (!room || room.owner !== session.id) {
        return sendJson(res, 403, { error: 'Somente quem criou a sala pode encerrá-la.' });
      }
      closeRoom(code);
      return sendJson(res, 200, {});
    }

    if (route === '/token' && req.method === 'GET') {
      if (!KEY || !SECRET || !WS) return sendJson(res, 503, { error: 'O serviço de transmissão não está configurado.' });
      if (!room || room.expires < Date.now()) return sendJson(res, 404, { error: 'Código inválido ou sala encerrada.' });
      // members guarda quem já pediu entrada, mas ninguém sai dessa lista. Por isso, ao chegar no limite,
      // confere no LiveKit quantas pessoas estão dentro de verdade antes de dizer que a sala está cheia.
      if (!room.members.has(session.id) && room.members.size >= MAX_MEMBERS) {
        const live = await liveCount(code);
        if (live !== null && live >= MAX_MEMBERS) return sendJson(res, 403, { error: 'A sala está cheia.' });
      }
      room.members.set(session.id, session.name);
      const token = liveKitToken({
        room: code,
        roomJoin: true,
        canPublish: true,
        canSubscribe: true,
        canPublishData: true
      }, session.name, session.id);
      return sendJson(res, 200, { owner: room.owner === session.id, url: WS, token });
    }
  }

  if (route === '/login') return sendPage(res, 'login.html');
  sendPage(res, session ? 'index.html' : 'login.html');
}

// Qualquer erro inesperado vira uma resposta 500 em vez de derrubar o servidor inteiro.
const server = http.createServer((req, res) => handle(req, res).catch(error => {
  console.warn('Erro inesperado:', error.message);
  if (!res.headersSent) res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify({ error: 'Erro interno do servidor.' }));
}));
process.on('unhandledRejection', error => console.warn('Falha não tratada:', error?.message || error));

server.listen(PORT, () => console.log(`TelaZ iniciado na porta ${PORT}.`));
