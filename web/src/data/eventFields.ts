/** Presentation only: all original fields remain in the shared raw view. */
export function eventKeyFields(fields:Record<string,unknown>,raw=""):[string,string][]{
  const leaves:[string,string][]=[];
  function visit(value:unknown,path:string){if(value===null||value===undefined||value==="")return;
    if(Array.isArray(value))return;
    if(typeof value==="object"){Object.entries(value as Record<string,unknown>).forEach(([key,child])=>visit(child,path?`${path}.${key}`:key));return;}
    leaves.push([path,String(value)]);}
  visit(fields,"");
  if(raw && !raw.trimStart().startsWith("{")){
    const queue=raw.match(/\]:\s*([A-Z0-9]+):/);
    if(queue)leaves.push(["queue_id",queue[1]]);
    for(const match of raw.matchAll(/\b([A-Za-z_][\w.-]*)=(<[^>]*>|"[^"]*"|[^,\s]+)/g))leaves.push([match[1],match[2]]);
  }
  const priority=[/action|interface|direction|protocol/i,/srcip|sourceip|orig_h|srcport|sourceport/i,/dstip|destinationip|resp_h|dstport|destinationport/i,
    /signature|eventid|outcome|status|result/i,/image|process|parent|commandline|scriptblock/i,/user|account/i,/method|url|uri|path/i,
    /sender|recipient|queue|message.?id|subject/i,/hash|filename|targetobject|uid|session|flow/i];
  const rank=(key:string)=>{const n=priority.findIndex(pattern=>pattern.test(key));return n<0?priority.length:n;};
  const seen=new Set<string>();
  return leaves.sort((a,b)=>rank(a[0])-rank(b[0])).filter(([key,value])=>{
    const canonical=key.split('.').pop()!.toLowerCase()+':'+value;if(seen.has(canonical))return false;seen.add(canonical);return true;
  });
}
