import fs from 'node:fs';
import { decryptCrypt5Direct } from './happ_crypt5.mjs';

const keysUrl = new URL('./crypt5-keys.json', import.meta.url);
const keytable = JSON.parse(fs.readFileSync(keysUrl, 'utf8'));

const links = process.argv.slice(2);
for (const link of links) {
  const prefix = 'happ://crypt5/';
  if (!link.startsWith(prefix)) continue;
  const payload = link.slice(prefix.length);
  try {
    const url = decryptCrypt5Direct(payload, keytable);
    console.log(url.trim());
  } catch (err) {
    console.error(`ERR:${err.message}`);
  }
}
