const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const dir = process.env.CF_BROWSER_COVERAGE;
const web = path.join(__dirname, '../web');
// Page modules served by scripts/serve_pwa.py; ceremony.mjs belongs to desktop sign-in.
const modules = ['/passkeys.mjs'];
for (const folder of ['preview', 'vault']) {
  for (const file of fs.readdirSync(path.join(web, folder))) {
    if (file.endsWith('.mjs') && !file.endsWith('.test.mjs')) modules.push(`/${folder}/${file}`);
  }
}

module.exports = async function startCoverage(page) {
  if (!dir) return () => {};
  await page.coverage.startJSCoverage({ resetOnNavigation: false });
  return async () => {
    const scripts = [];
    for (const { url, source, functions } of await page.coverage.stopJSCoverage()) {
      const name = new URL(url).pathname;
      if (!modules.includes(name)) continue;
      assert.equal(source === fs.readFileSync(path.join(web, name), 'utf8'), true, name);
      scripts.push({ name, ranges: functions.flatMap(fn => fn.ranges) });
    }
    assert.ok(scripts.length, 'No vault or preview JavaScript captured');
    fs.appendFileSync(path.join(dir, 'scripts.jsonl'), JSON.stringify(scripts) + '\n');
  };
};

if (require.main === module) {
  const scripts = fs.readFileSync(path.join(dir, 'scripts.jsonl'), 'utf8').trim().split('\n').flatMap(line => JSON.parse(line));
  let covered = 0, total = 0;
  console.log('### Chromium page JavaScript: IndexedDB and native vault journeys\n\nExcludes Wasm, generated bindings and service workers.\n');
  console.log('| Module | Covered / total UTF-16 code units | Coverage |\n|---|---:|---:|');
  function row(name, hits, size) {
    console.log(`| ${name} | ${hits} / ${size} | ${(100 * hits / size).toFixed(2)}% |`);
  }
  for (const name of modules) {
    const size = fs.readFileSync(path.join(web, name), 'utf8').length;
    const union = new Uint8Array(size);
    for (const script of scripts) {
      if (script.name !== name) continue;
      // Resolve nested V8 ranges within each load before unioning across journeys.
      const load = new Uint8Array(size);
      script.ranges.sort((a, b) => a.startOffset - b.startOffset || b.endOffset - a.endOffset);
      for (const r of script.ranges) load.fill(r.count > 0, r.startOffset, r.endOffset);
      for (let i = 0; i < size; i++) union[i] |= load[i];
    }
    const hits = union.reduce((sum, value) => sum + value, 0);
    row(name, hits, size);
    covered += hits;
    total += size;
  }
  row('**All modules**', covered, total);
}
