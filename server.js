// Servidor sem dependências: serve a página e gera tokens do LiveKit (JWT HS256).
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const { LIVEKIT_API_KEY: KEY, LIVEKIT_API_SECRET: SECRET, LIVEKIT_URL: URL_WS, PORT = 3000 } = process.env;
if (!KEY || !SECRET || !URL_WS) console.warn('Faltam LIVEKIT_URL, LIVEKIT_API_KEY ou LIVEKIT_API_SECRET.');

const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');

function makeToken(room, name) {
  const now = Math.floor(Date.now() / 1000);
  const head = b64({ alg: 'HS256', typ: 'JWT' });
  const body = b64({
    iss: KEY, sub: name + '-' + crypto.randomBytes(3).toString('hex'), name,
    nbf: now, exp: now + 6 * 3600,
    video: { room, roomJoin: true, canPublish: true, canSubscribe: true, canPublishData: true },
  });
  const sig = crypto.createHmac('sha256', SECRET).update(head + '.' + body).digest('base64url');
  return `${head}.${body}.${sig}`;
}

http.createServer((req, res) => {
  const u = new URL(req.url, 'http://x');
  if (u.pathname === '/token') {
    const room = (u.searchParams.get('room') || '').replace(/[^\w-]/g, '').slice(0, 40);
    const name = (u.searchParams.get('name') || 'Anônimo').slice(0, 30);
    if (!room) { res.writeHead(400); return res.end('sala inválida'); }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    return res.end(JSON.stringify({ token: makeToken(room, name), url: URL_WS }));
  }
  fs.readFile(path.join(__dirname, 'public', 'index.html'), (e, d) => {
    if (e) { res.writeHead(500); return res.end('index.html não encontrado'); }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(d);
  });
}).listen(PORT, () => console.log('Rodando em http://localhost:' + PORT));
