// Forges tokens for T2 from a real one. Runs inside the stub-backend image:
//   node -e "$(cat forge.js)" <mode> <real token>
// Modes: none, resigned (same kid, another key), unknown-kid, tampered.
const crypto = require('node:crypto');
const [mode, real] = process.argv.slice(1);
const [h, p, s] = real.split('.');
const header = JSON.parse(Buffer.from(h, 'base64url'));
const claims = JSON.parse(Buffer.from(p, 'base64url'));
const enc = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const resign = (hd, cl) => {
  const data = `${enc(hd)}.${enc(cl)}`;
  return `${data}.${crypto.sign('sha256', Buffer.from(data), privateKey).toString('base64url')}`;
};
const out = {
  none: () => `${enc({ ...header, alg: 'none' })}.${p}.x`,
  resigned: () => resign(header, claims),
  'unknown-kid': () => resign({ ...header, kid: 'forged-kid' }, claims),
  tampered: () => `${h}.${enc({ ...claims, sub: 'someone-else' })}.${s}`,
}[mode];
if (!out) { console.error('unknown mode'); process.exit(2); }
console.log(out());
