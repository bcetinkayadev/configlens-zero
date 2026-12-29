import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {createHash} from 'node:crypto';
const read=p=>readFileSync(p,'utf8'),cat=JSON.parse(read('web/catalog.json')),src=read('web/app.js');
const model=src.split('const root=')[0]+'return {sample,parseSummary};})();';
const context={window:{catalog:cat},document:{getElementById:()=>null}};
const {sample,parseSummary}=vm.runInNewContext(model,context);
test('80 distinct controls in 8 sections',()=>{
 assert.equal(Object.keys(cat).length,80);
 assert.equal(new Set(Object.values(cat).map(x=>x[0])).size,8);
 assert.ok(Object.values(cat).every(x=>x.length===3&&x.every(Boolean)));
 assert.equal(sample().length,80);assert.equal(sample().filter((x,i)=>x.level!==sample(true)[i].level).length,8);
});
test('summary parser rejects wrong or repeated IDs, ignores arbitrary text',()=>{
 const data={format:'btester/1',rows:sample()};
 data.rows[0].detail='<script>';
 assert.equal(parseSummary(JSON.stringify(data)).length,80);
 assert.ok(!JSON.stringify(parseSummary(JSON.stringify(data))).includes('<script>'));
 assert.throws(()=>parseSummary('{"format":"btester/1"}'));
 data.rows[0].id=data.rows[1].id;assert.throws(()=>parseSummary(JSON.stringify(data)));
});
test('local and online rendering have no telemetry or upload requests',()=>{
 assert.doesNotMatch(src,/\b(fetch|WebSocket|XMLHttpRequest|sendBeacon|eval)\s*\(/);
 for(const p of ['web/index.html','web/report.html'])assert.match(read(p),/connect-src 'none'/);
});
test('published package checksum',()=>{
 const v=createHash('sha256').update(readFileSync('downloads/BTester-Windows-x64.zip')).digest('hex');
 assert.equal(read('downloads/SHA256SUMS.txt').split(' ')[0],v);
});
