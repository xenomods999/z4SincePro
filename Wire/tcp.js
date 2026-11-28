'use strict';
const net = require('node:net');

function createTcpRelay(cfg, stats, log) {
  const sessions = new Set();
  const server = net.createServer({ allowHalfOpen: true }, client => {
    if (sessions.size >= cfg.maxSessions) return client.destroy();
    const upstream = net.createConnection({
      host: cfg.relayHost, port: cfg.relayTcp, allowHalfOpen: true,
    });
    const session = { client, upstream };
    sessions.add(session);
    let cleaned = false;
    function cleanup() {
      if (cleaned) return;
      cleaned = true;
      sessions.delete(session);
      client.destroy();
      upstream.destroy();
    }
    client.setTimeout(cfg.idleMs, cleanup);
    upstream.setTimeout(cfg.idleMs, cleanup);
    client.on('error', cleanup);
    upstream.on('error', error => {
      log('warn', 'TCP upstream: ' + error.message);
      cleanup();
    });
    client.on('close', cleanup);
    upstream.on('close', cleanup);
    client.on('data', data => { stats.tcp_rx += data.length; });
    upstream.on('data', data => { stats.tcp_tx += data.length; });
    client.pipe(upstream);
    upstream.pipe(client);
  });
  return {
    server,
    count: () => sessions.size,
    close() {
      for (const { client, upstream } of sessions) {
        client.destroy();
        upstream.destroy();
      }
      try { server.close(); } catch {}
    },
  };
}
module.exports = { createTcpRelay };
