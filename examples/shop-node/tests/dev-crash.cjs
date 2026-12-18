// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 TestRelic AI and RelicDig contributors

// Minimal dev server for the CLI recovery test. Only serve the shop fixtures.
const fs = require('node:fs');
const http = require('node:http');
const files = new Map([
  ['/', ['index.html', 'text/html']],
  ['/app.js', ['app.js', 'text/javascript']],
  ['/styles.css', ['styles.css', 'text/css']],
]);
const marker = process.env.SHOP_CRASH_MARKER;
http.createServer((req, res) => {
  if (req.url === '/ready') return res.end('ready');
  if (req.url === '/' && !fs.existsSync(marker)) {
    fs.writeFileSync(marker, 'crashed');
    process.exit(1);
  }
  const file = files.get(req.url);
  if (!file) return res.writeHead(404).end();
  res.setHeader('Content-Type', file[1]);
  res.end(fs.readFileSync('frontend/src/' + file[0]));
}).listen(Number(process.env.PORT), '127.0.0.1');
