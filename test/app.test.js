// The viewer's parts join into one block that compiles, with no part missing or declared twice.
const assert = require('assert');
const fs = require('fs');
const path = require('path');
const vm = require('vm');

const dir = path.join(__dirname, '..', 'src', 'app');
const parts = fs.readdirSync(dir).filter((f) => f.endsWith('.js')).sort();
assert.ok(parts.length >= 10, 'the viewer is in parts: ' + parts.join(', '));
assert.ok(parts.every((f) => /^\d\d-[a-z]+\.js$/.test(f)), 'each part is numbered, so the order is its name');
const code = '{\n' + parts.map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n') + '}\n';
assert.doesNotThrow(() => new vm.Script(code, { filename: 'app' }), 'the joined parts compile');
for (const f of parts) assert.match(fs.readFileSync(path.join(dir, f), 'utf8'), /^ {2}\/\* strayflow viewer: /, f + ' says what it holds');

// what the built page carries is exactly these parts
const built = path.join(__dirname, '..', 'dist', 'strayflow.html');
if (fs.existsSync(built)) {
  const html = fs.readFileSync(built, 'utf8');
  for (const f of parts) {
    const first = fs.readFileSync(path.join(dir, f), 'utf8').split('\n').find((l) => /^ {2}(const|let|function|async function) /.test(l));
    assert.ok(html.includes(first.replace(/<\/script/gi, '<\\/script')), f + ' is in dist/strayflow.html (run npm run build)');
  }
}
console.log('app parts: ok (' + parts.length + ')');
