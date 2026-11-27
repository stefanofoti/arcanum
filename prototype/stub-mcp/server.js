// Stub MCP server of application 1 for the Phase 0 prototype.
// WP 0.1: health check only. WP 0.8 uses it for the MCP authorization checks
// (V4): protected-resource metadata and audience validation.
'use strict';
const http = require('node:http');

const PORT = Number(process.env.PORT || 8080);

const server = http.createServer((req, res) => {
  const url = new URL(req.url, 'http://local');
  if (req.method === 'GET' && url.pathname === '/healthz') {
    res.writeHead(200, { 'content-type': 'application/json' });
    return res.end(JSON.stringify({ status: 'ok', service: 'mcp-app1' }));
  }
  // Every MCP request is unauthenticated until WP 0.8.
  res.writeHead(401, { 'content-type': 'application/json', 'www-authenticate': 'Bearer' });
  res.end(JSON.stringify({ code: 'invalid_token' }));
});

server.listen(PORT, () => console.log(`mcp-app1 listening on :${PORT}`));
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => server.close(() => process.exit(0)));
