import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import ts from 'typescript';
const compile = source => ts.transpileModule(source,{compilerOptions:{target:ts.ScriptTarget.ES2022,module:ts.ModuleKind.ESNext}}).outputText;
const source = fs.readFileSync(new URL('../src/data/normalize.ts',import.meta.url),'utf8');
const {normalizeSnapshot}=await import('data:text/javascript;base64,'+Buffer.from(compile(source)).toString('base64'));

test('investigation narrative uses saved report, preserves triage and never promotes unsupported Findings',()=>{
  const triage='Cảnh báo dưới ngưỡng mở ca; cần kiểm chứng bằng bằng chứng thực tế';
  const narrative='Host A recorded a process connection. Its relationship to host B is unverified; no successful data transfer is established.';
  const base={id:'same-ioc',snapshotType:'artifact',runId:'first',runStatus:'completed',state:{ioc:'192.0.2.1',initial_hypothesis:{suspected_intent:triage},re_triage_reasoning:'Partial; destination reception not verified'},assessment:{findings:[{detail:'Compromise confirmed',evidence_refs:[{index:'a',id:'1'}]}]}};
  const first=normalizeSnapshot({...base,report:'## Investigation summary\n\n'+narrative+'\n\n## Other\nsecret unrelated text'});
  assert.equal(first.summary,narrative);
  assert.equal(first.metadata.initialTriageAssessment,triage);
  assert.equal(first.metadata.investigationVerdict,base.state.re_triage_reasoning);
  const presented=normalizeSnapshot({...base,caseSummary:'Short saved summary.',investigationSummary:narrative,category:'Review',presentationProvenance:{run_id:'first'}});
  assert.equal(presented.summary,narrative);
  assert.equal(presented.metadata.caseSummary,'Short saved summary.');
  assert.equal(presented.metadata.presentationProvenance.run_id,'first');
  assert.ok(!first.summary.includes('Compromise confirmed'));
  const other=normalizeSnapshot({...base,runId:'second',report:'## Executive summary\n\nAdministrative work observed; authorization remains unverified.'});
  assert.notEqual(first.summary,other.summary);
  const legacy=normalizeSnapshot(base);
  assert.match(legacy.summary,/No dedicated investigation summary/);
  assert.ok(!legacy.summary.includes(triage));
  const failed=normalizeSnapshot({...base,runStatus:'failed',assessment:{findings:[]}});
  assert.match(failed.summary,/did not complete successfully/);
  assert.ok(!failed.summary.includes('Compromise confirmed'));
  const listOnly=normalizeSnapshot({...base,report:'## Investigation summary\n\n- Compromise confirmed\n- all good'});
  assert.match(listOnly.summary,/No dedicated investigation summary/);
});

test('report pages retain the complete text and Unicode at boundaries',async()=>{
  const source=fs.readFileSync(new URL('../src/data/reportPage.ts',import.meta.url),'utf8');
  const {REPORT_PAGE_SIZE:size,reportPageBounds}=await import('data:text/javascript;base64,'+Buffer.from(compile(source)).toString('base64'));
  const text='x'.repeat(size-1)+'😀'+'saved evidence\n'.repeat(350000);
  const pages=Array.from({length:Math.ceil(text.length/size)},(_,i)=>text.slice(...reportPageBounds(text,i)));
  assert.equal(pages.join(''),text);
  assert.ok(pages.every(page=>page.length<=size+1));
  assert.ok(!/[\ud800-\udbff]$/.test(pages[0]));
  assert.deepEqual(reportPageBounds('',0),[0,0]);
});

test('large repeated flows and isolated groups retain ordered refs with linear Set construction',()=>{
  const count=4000;
  const events=Array.from({length:count},(_,i)=>({_evidence:{index:'archive',id:String(i)},rule:{description:'same observation'}}));
  const connections=events.map((e,i)=>({evidence_ref:e._evidence,src_ip:'192.0.2.1',destination_ip:'192.0.2.2',destination_port:80}));
  const OriginalSet=globalThis.Set;let visited=0;
  globalThis.Set=class extends OriginalSet{constructor(values){const collected=values?[...values]:[];visited+=collected.length;super(collected);}};
  let value,grouped;
  try{
    value=normalizeSnapshot({id:'actual',snapshotType:'artifact',events,assessment:{connections}});
    grouped=normalizeSnapshot({id:'actual',snapshotType:'artifact',events});
  }finally{globalThis.Set=OriginalSet;}
  const expected=events.map(e=>'archive/'+e._evidence.id);
  assert.equal(value.evidence.length,count);
  assert.equal(value.edges.length,1);
  assert.deepEqual(value.edges[0].evidenceIds,expected);
  assert.deepEqual(value.nodes.find(n=>n.id==='ip:192.0.2.1').evidenceIds,expected);
  assert.equal(grouped.nodes.length,1);
  assert.deepEqual(grouped.nodes[0].evidenceIds,expected);
  assert.ok(visited<count*20,`Set inputs visited ${visited} values for ${count} records`);
});

test('resource continues polling active sessions, stops terminal updates and visibility reloads',async()=>{
  const source=fs.readFileSync(new URL('../src/live/useResource.ts',import.meta.url),'utf8');
  const timers=[],effects=[],listeners=new Map();let calls=0;
  const globals={document:globalThis.document,setTimeout:globalThis.setTimeout,clearTimeout:globalThis.clearTimeout};
  globalThis.__resourceTestHooks={useState:value=>[typeof value==='function'?value():value,()=>{}],useEffect:fn=>effects.push(fn())};
  globalThis.document={hidden:false,addEventListener:(name,fn)=>listeners.set(name,fn),removeEventListener:name=>listeners.delete(name)};
  globalThis.setTimeout=fn=>{timers.push(fn);return timers.length;};globalThis.clearTimeout=()=>{};
  try{
    const compiled=compile(source).replace(/import \{ useEffect, useState \} from "react";/,'const {useEffect,useState}=globalThis.__resourceTestHooks;');
    const {useResource}=await import('data:text/javascript;base64,'+Buffer.from(compiled).toString('base64'));
    useResource(async()=>({runStatus:++calls===1?'running':'completed'}),10000,data=>data.runStatus==='running');
    await new Promise(resolve=>setImmediate(resolve));
    assert.equal(calls,1);assert.equal(timers.length,1);
    timers.shift()();await new Promise(resolve=>setImmediate(resolve));
    assert.equal(calls,2);assert.equal(timers.length,0);
    listeners.get('visibilitychange')();await new Promise(resolve=>setImmediate(resolve));
    assert.equal(calls,2);
  }finally{
    for(const cleanup of effects)cleanup?.();
    Object.assign(globalThis,globals);delete globalThis.__resourceTestHooks;
  }
});
