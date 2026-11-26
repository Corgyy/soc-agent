import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import ts from 'typescript';
const code=ts.transpileModule(fs.readFileSync(new URL('../src/data/eventFields.ts',import.meta.url),'utf8'),{compilerOptions:{module:ts.ModuleKind.ESNext,target:ts.ScriptTarget.ES2022}}).outputText;
const {eventKeyFields}=await import('data:text/javascript;base64,'+Buffer.from(code).toString('base64'));
test('event details expose nested script and mail identity, omit empty fields, retain zero and false',()=>{
  const fields=eventKeyFields({EventID:'',win:{eventdata:{scriptBlockText:'Get-Process',user:'analyst'}},mail:{sender:'sender@example.test',queue_id:'queue-one'},action:false,status:0});
  assert.ok(fields.some(([k,v])=>k.endsWith('scriptBlockText')&&v==='Get-Process'));
  assert.ok(fields.some(([k,v])=>k.endsWith('queue_id')&&v==='queue-one'));
  assert.ok(!fields.some(([k])=>k==='EventID'));
  assert.ok(fields.some(([,v])=>v==='0')&&fields.some(([,v])=>v==='false'));
});
test('unknown-source scalar fields stay readable and equivalent aliases do not duplicate nested values',()=>{
  const fields=eventKeyFields({custom_counter:9,User:'analyst',nested:{user:'analyst'}});
  assert.ok(fields.some(([k,v])=>k==='custom_counter'&&v==='9'));
  assert.equal(fields.filter(([,v])=>v==='analyst').length,1);
});
