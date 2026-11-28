'use strict';
const dgram = require('node:dgram');

function createUdpRelay(cfg, stats, log) {
  const server = dgram.createSocket('udp4');
  const sessions = new Map();
  let stopping = false;

  function remove(key, session) {
    if (sessions.get(key) !== session) return;
    sessions.delete(key);
    clearTimeout(session.timer);
    try { session.socket.close(); } catch {}
  }

  function refresh(key, session) {
    clearTimeout(session.timer);
    session.timer = setTimeout(() => remove(key, session), cfg.idleMs);
    session.timer.unref();
  }

  function forward(session, data) {
    session.socket.send(data, error => {
      if (error) log('warn', 'UDP upstream: ' + error.message);
      else stats.udp_tx++;
    });
  }

  server.on('message', (data, remote) => {
    if (stopping || data.length > 65507) return;
    stats.udp_rx++;
    const key = remote.address + ':' + remote.port;
    let session = sessions.get(key);
    if (!session) {
      if (sessions.size >= cfg.maxSessions) return;
      session = { socket: dgram.createSocket('udp4'), ready: false, queue: [], bytes: 0 };
      sessions.set(key, session);
      session.socket.on('error', error => {
        log('warn', 'UDP upstream: ' + error.message);
        remove(key, session);
      });
      session.socket.on('message', reply => {
        if (stopping || sessions.get(key) !== session) return;
        refresh(key, session);
        server.send(reply, remote.port, remote.address, error => {
          if (!error) stats.udp_tx++;
        });
      });
      // Satu socket upstream untuk setiap klien; jawapan tidak dibroadcast.
      session.socket.connect(cfg.relayUdp, cfg.relayHost, () => {
        if (stopping || sessions.get(key) !== session) return;
        session.ready = true;
        for (const payload of session.queue) forward(session, payload);
        session.queue = [];
        session.bytes = 0;
      });
    }
    refresh(key, session);
    if (session.ready) forward(session, data);
    else if (session.bytes + data.length <= 1048576) {
      session.queue.push(Buffer.from(data));
      session.bytes += data.length;
    }
  });
  return {
    server,
    count: () => sessions.size,
    close() {
      stopping = true;
      for (const [key, session] of sessions) remove(key, session);
      try { server.close(); } catch {}
    },
  };
}
module.exports = { createUdpRelay };
