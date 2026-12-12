// Test the JavaScript inside the distributed Python file, without a browser.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, 'daybreak_studio.py'), 'utf8');
const script = source.split('<script>')[1].split('</script>')[0];
const context = vm.createContext({
  window: {}, document: {addEventListener() {}}, crypto: require('node:crypto').webcrypto,
  TextEncoder, TextDecoder, atob, btoa
});
const studio = vm.runInContext(script.slice(0, script.indexOf('/* ===== MAIN ===== */')) +
  '\n;({parseReport, init, validate, lock, unlock, hash, parts, verifySnapshots})', context);
const {parseReport} = studio;
const parse = data => parseReport('\ufeff'+JSON.stringify(data), 'demo.json');
test('Daybreak JSON preserves identity and baseline', () => {
  const f = {rule_id:'S1',engine:'demo',severity:'critical',confidence:.87,title:'Demo',path:'src/1+2#3.cs',line:9,column:4,evidence:'demo text',guidance:'Review',fingerprint:'hash',suppressed:true};
  const {records:[r]} = parse({metadata:{},findings:[f]});
  assert.equal(r.status, 'Accepted');
  assert.equal(r.rule, 'S1');
  assert.equal(r.sourceId, 'hash');
  assert.equal(r.path, f.path);
  assert.equal(r.severity,'Critical');
  assert.equal(r.line,9);
  for (const substr of ['0.87','demo text','Review','Column: 4']) assert.ok(r.detail.includes(substr));
});
test('Codex review preserves Windows paths and numeric zero priority', () => {
  const f = {title:'Test',body:'Review note',code_location:{absolute_file_path:'C:\\a b\\c.rs',line_range:{start:5}},priority:0};
  const {records:[r]} = parse({findings:[f]});
  assert.equal(r.severity,'Unknown');
  assert.ok(r.detail.includes('Priority: 0'));
  assert.equal(r.path,f.code_location.absolute_file_path);
  assert.equal(r.line,5);
});
test('SARIF descriptor index, direct URI, multiple runs, explicit severity, context', () => {
  const f = {ruleId:'ABC',level:'error',locations:[{physicalLocation:{artifactLocation:{uri:'app.py'},region:{startLine:7,startColumn:4}}}],partialFingerprints:{primaryLocationLineHash:'H'},message:{text:'Review me'}};
  const driver = {name:'Demo',rules:[{id:'ABC',shortDescription:{text:'Demo record'},help:{text:'Do a review'}}]};
  const {records:[a,b]} = parse({version:'2.1.0',runs:[{tool:{driver},results:[f]},{tool:{driver},artifacts:[{location:{uri:'demo.cpp'}}],results:[{ruleIndex:0,properties:{severity:'critical'},level:'error',locations:[{physicalLocation:{artifactLocation:{index:0}}}]}]}]});
  assert.equal(a.title,'Demo record');
  assert.equal(a.severity,'High');
  assert.equal(a.line,7);
  assert.equal(a.sourceId,'H');
  assert.ok(a.detail.includes('Do a review'));
  assert.ok(a.detail.includes('SARIF level: error'));
  assert.equal(b.rule,'ABC');
  assert.equal(b.path,'demo.cpp');
  assert.equal(b.severity,'Critical');
});
test('Notes are plain text and free from inference', () => {
  const txt = '<b>Critical</b>\nSome high priority notes.';
  const {records:[r]} = parseReport(txt,'review.MD');
  assert.equal(r.detail,txt);
  assert.equal(r.severity,'Unknown');
});
test('Status and owner preserved; no names interpreted as prototypes', () => {
  const {records:[r]}=parse([{path:'file',body:'message',owner:'team',status:'In review',severity:'constructor',id:0}]);
  assert.equal(r.status,'In review');
  assert.equal(r.severity,'Unknown');
  assert.equal(r.owner,'team');
  assert.equal(r.sourceId,'0');
});
test('Malformed reports and limits', () => {
  for (const invalid of [null, false, [], {}, {findings:[null]}, {findings:[{}]}, {runs:null}, {runs:[{results:{}}]}, {runs:[],version:'1'}]) assert.throws(()=>parse(invalid));
  assert.throws(()=>parseReport('nonsense', 'bad.json'),/Invalid JSON/);
  assert.throws(()=>parseReport('', 'bad.txt'),/empty/);
  const a = Array(5000).fill({title:'Demo'});
  assert.equal(parse(a).records.length,5000);
  assert.throws(()=>parse([...a, a[0]]),/5,000/);
});

test('Records share one budget per path and cannot exceed the project total', () => {
  const {records} = parse([{path:'a', title:'First'}, {path:'a', title:'Second'}]);
  const project = studio.init('Demo', records);
  assert.equal(project.wallets.length, 1);
  assert.equal(studio.validate(project), project);
  project.wallets[0].limit = project.total + 1;
  assert.throws(() => studio.validate(project));
});

test('Sectioning retains long paragraphs and supplementary characters', () => {
  const detail = 'x'.repeat(1799) + '🌐' + 'y'.repeat(2000);
  const sections = studio.parts({detail});
  assert.equal(sections.join(''), detail);
  assert.ok(sections.every(s => s.isWellFormed()));
});

test('Encrypted project round trip, incorrect password and altered milestone', async () => {
  const project = studio.init('Demo', parse([{path:'a', title:'First'}]).records);
  const snapshot = {name:'Review', at:project.created, status:['Open'], evidence:[0], usage:[0]};
  snapshot.digest = await studio.hash(JSON.stringify(snapshot));
  project.snapshots.push(snapshot);
  const raw = JSON.stringify(project);
  const encrypted = await studio.lock(raw, 'demo passphrase');
  const restored = await studio.unlock(encrypted, 'demo passphrase');
  assert.equal(JSON.stringify(await studio.verifySnapshots(restored)), raw);
  await assert.rejects(studio.unlock(encrypted, 'other passphrase'));
  restored.snapshots[0].name = 'Modified';
  await assert.rejects(studio.verifySnapshots(restored));
});
