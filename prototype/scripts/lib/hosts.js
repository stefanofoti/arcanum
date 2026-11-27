// Host names of the prototype for the browser steps, as in hosts.sh:
// <host><HOST_SUFFIX>. The shell scripts export HOST_SUFFIX from .env.
const SUFFIX = process.env.HOST_SUFFIX || '.proto.localhost';
const NAMES = ['auth', 'app1', 'app1-acme', 'app2', 'mcp', 'arcanum', 'arcanum-acme', 'google-mock', 'v2probe'];
const host = (name) => name + SUFFIX;

module.exports = {
  SUFFIX,
  host,
  url: (name, path = '') => `https://${host(name)}${path}`,
  isProto: (u) => NAMES.some((n) => new URL(u).hostname === host(n)),
  // Chromium reaches Caddy on 127.0.0.1 under every prototype name, whether
  // or not the names resolve yet; every other name (Google) resolves normally.
  resolverArg: `--host-resolver-rules=${NAMES.map((n) => `MAP ${host(n)} 127.0.0.1`).join(', ')}`,
};
