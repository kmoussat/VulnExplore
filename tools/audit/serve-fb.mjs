// Approximates Firebase Hosting for local checks: static files, SPA rewrite, /data/** 404, headers from firebase.json ("**" block).
import http from 'node:http'; import fs from 'node:fs'; import path from 'node:path';
const [root, fbjson, port] = process.argv.slice(2);
const cfg = JSON.parse(fs.readFileSync(fbjson, 'utf8')).hosting;
const global = Object.fromEntries((cfg.headers.find(h => h.source === '**')?.headers ?? []).map(h => [h.key, h.value]));
const prefixed = cfg.headers.filter(h => /^\/[a-z]+\/\*\*$/.test(h.source)).map(h => ({ prefix: h.source.slice(0, -2), headers: Object.fromEntries(h.headers.map(x => [x.key, x.value])) }));
const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.webmanifest': 'application/manifest+json', '.woff2': 'font/woff2' };
http.createServer((req, res) => {
  let p = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  let file = path.join(root, p);
  if (!file.startsWith(root)) { res.writeHead(403).end(); return; }
  let status = 200;
  // a directory with an index.html is served at the path without a trailing slash (firebase.json: trailingSlash false)
  if (fs.existsSync(file) && fs.statSync(file).isDirectory() && fs.existsSync(path.join(file, 'index.html'))) file = path.join(file, 'index.html');
  if (!fs.existsSync(file) || fs.statSync(file).isDirectory()) {
    if (p.startsWith('/data/')) { res.writeHead(404, global).end('not found'); return; }
    file = path.join(root, 'index.html');
  }
  const extra = Object.assign({}, ...prefixed.filter(x => p.startsWith(x.prefix)).map(x => x.headers));
  const headers = { ...global, ...extra, 'Content-Type': types[path.extname(file)] ?? 'application/octet-stream' };
  if (/index\.html|ngsw|manifest|safety-worker/.test(file)) headers['Cache-Control'] = 'no-cache';
  res.writeHead(status, headers); fs.createReadStream(file).pipe(res);
}).listen(Number(port), () => console.log('listening', port));
