// Disposable TLS-terminating reverse proxy used only by adapter_browser.py.
// It forwards the public Host, Origin, Cookie and HTTP/1.1 upgrade headers
// unchanged to the in-process HTTP upstream.
const https = require("node:https");
const http = require("node:http");
const net = require("node:net");
const fs = require("node:fs");

const [listenPort, upstreamPort, keyPath, certPath] = process.argv.slice(2);
if (![listenPort, upstreamPort, keyPath, certPath].every(Boolean)) {
  throw new Error("listen port, upstream port, key and certificate are required");
}

const server = https.createServer({
  key: fs.readFileSync(keyPath),
  cert: fs.readFileSync(certPath),
}, (request, response) => {
  const upstream = http.request({
    hostname: "127.0.0.1",
    port: Number(upstreamPort),
    method: request.method,
    path: request.url,
    headers: { ...request.headers, "x-forwarded-proto": "https" },
  }, upstreamResponse => {
    response.writeHead(upstreamResponse.statusCode, upstreamResponse.statusMessage,
      upstreamResponse.headers);
    upstreamResponse.pipe(response);
  });
  upstream.on("error", () => response.destroy());
  request.pipe(upstream);
});

server.on("upgrade", (request, client, head) => {
  const upstream = net.connect(Number(upstreamPort), "127.0.0.1");
  upstream.once("connect", () => {
    const lines = [`${request.method} ${request.url} HTTP/${request.httpVersion}`];
    const headers = new Map();
    for (let index = 0; index < request.rawHeaders.length; index += 2) {
      headers.set(request.rawHeaders[index].toLowerCase(),
        [request.rawHeaders[index], request.rawHeaders[index + 1]]);
    }
    headers.set("x-forwarded-proto", ["X-Forwarded-Proto", "https"]);
    for (const [name, value] of headers.values()) {
      lines.push(`${name}: ${value}`);
    }
    upstream.write(lines.join("\r\n") + "\r\n\r\n");
    if (head.length) upstream.write(head);
    upstream.pipe(client);
    client.pipe(upstream);
  });
  upstream.on("error", () => client.destroy());
  client.on("error", () => upstream.destroy());
});

server.listen(Number(listenPort), "127.0.0.1");
server.on("listening", () => process.stdout.write("proxy ready\n"));
server.on("error", error => {
  process.stderr.write(error.message + "\n");
  process.exitCode = 1;
});
