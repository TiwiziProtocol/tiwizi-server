// Independently hosted synthetic issuer for API verification acceptance.
// Serves public issuer documents over real HTTPS and records every request it receives.
import { createServer } from "node:https";
import { appendFileSync, readFileSync } from "node:fs";
import { join } from "node:path";

const directory = process.env.TIWIZI_FIXTURE_DIR;
const certificate = process.env.TIWIZI_TLS_CERT;
const privateKey = process.env.TIWIZI_TLS_KEY;
const address = process.env.TIWIZI_FIXTURE_ADDRESS || "11.0.0.1";
if (!directory || !certificate || !privateKey)
  throw new Error("FIXTURE_CONFIGURATION_REQUIRED");

const server = createServer(
  { cert: readFileSync(certificate), key: readFileSync(privateKey) },
  (request, response) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      const body = Buffer.concat(chunks);
      appendFileSync(
        join(directory, "requests.jsonl"),
        `${JSON.stringify({
          at: new Date().toISOString(),
          method: request.method,
          url: request.url,
          headers: request.headers,
          bodyBytes: body.length,
          body: body.toString("utf8"),
        })}\n`,
      );
      // Routes are re-read per request so the test can change what the issuer publishes.
      let routes = {};
      try {
        routes = JSON.parse(
          readFileSync(join(directory, "routes.json"), "utf8"),
        );
      } catch {
        routes = {};
      }
      const route = request.method === "GET" ? routes[request.url] : undefined;
      if (!route) {
        response
          .writeHead(404, { "content-type": "application/json" })
          .end("{}");
        return;
      }
      if (route.redirect) {
        response
          .writeHead(302, {
            location: route.redirect,
            "content-type": "application/json",
          })
          .end("{}");
        return;
      }
      if (route.drop) {
        request.socket.destroy();
        return;
      }
      const document = readFileSync(join(directory, route.file));
      response.writeHead(200, {
        "content-type": "application/ld+json",
        "content-length": document.length,
      });
      response.end(document);
    });
  },
);
server.listen(443, address, () =>
  process.stdout.write("API_HTTPS_FIXTURE_READY\n"),
);
process.on("SIGTERM", () => server.close(() => process.exit(0)));
