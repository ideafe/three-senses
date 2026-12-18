// Imported FIRST by every ipaws-test test file: fetch, the net, tls, http,
// https and http2 connect and request entry points, net.Socket#connect and
// dgram sockets all throw, so a test cannot reach FEMA by any of them.

import { syncBuiltinESMExports } from "node:module";
import net from "node:net";
import tls from "node:tls";
import http from "node:http";
import https from "node:https";
import http2 from "node:http2";
import dgram from "node:dgram";

const refuse = (what) => () => {
  throw new Error(`network refused in ipaws-test (${what})`);
};

globalThis.fetch = refuse("fetch");
net.connect = refuse("net.connect");
net.createConnection = refuse("net.createConnection");
tls.connect = refuse("tls.connect");
for (const [name, mod] of [["http", http], ["https", https]]) {
  mod.request = refuse(`${name}.request`);
  mod.get = refuse(`${name}.get`);
}
net.Socket.prototype.connect = refuse("net.Socket#connect");
http2.connect = refuse("http2.connect");
dgram.createSocket = refuse("dgram.createSocket");
syncBuiltinESMExports();
