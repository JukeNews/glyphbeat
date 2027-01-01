// Local temporary headless-Chrome scalar harness; no application UI, data, or external resources.
(()=> {
"use strict";
const PACK="glyphbeat_numeric_u28_pack_v1", UNPACK="glyphbeat_numeric_u28_unpack_v1";
const BASE=1n<<32n, BAD=(1n<<64n)-1n, MAX=(1<<28)-1;
const BOUNDARIES=[0,1,126,127,128,129,16382,16383,16384,16385,2097150,2097151,2097152,2097153,MAX-1,MAX];
const MALFORMED=[[0,0],[5,0],[1,128],[1,256],[2,32768],[2,33152],[2,256],[2,65536],[3,8421632],[3,8454144],[3,8487296],[3,16777216],[4,2155970816],[4,2172715008],[4,2172748160]];
const receipt=document.getElementById("receipt");
function need(ok,label){if(!ok)throw new Error(label)}
function fixture(){const out=BOUNDARIES.slice();let seed=0x0A17F3;
 for(let i=0;i<512;i++){seed=(Math.imul(seed,1664525)+1013904223)&MAX;out.push(seed)}
 need(out.length===528&&new Set(out).size===528,"fixture count");return out}
function oracle(n){const parts=[];do{parts.unshift(n%128);n=Math.floor(n/128)}while(n!==0);
 return parts.map((v,i)=>v+(i+1<parts.length?128:0))}
const hex=arr=>arr.map(v=>v.toString(16).padStart(2,"0")).join("");
function same(a,b){return a.length===b.length&&a.every((v,i)=>v===b[i])}
function hostU64(n){need(typeof n==="bigint"&&n>=0n&&n<=BAD,"outside u64");return n}
function validate(raw,want,traps,expectedCount){
 need(typeof raw==="bigint"&&typeof want==="bigint"&&BigInt.asUintN(64,raw)===want,"u64 mismatch");
 need(Array.isArray(traps)&&traps.length===expectedCount&&traps.every(t=>typeof t==="number"&&Number.isInteger(t)&&t===0),"trap receipt mismatch");
 return BigInt.asUintN(64,raw)}
function rejected(fn,label){let ok=false;try{fn()}catch{ok=true}need(ok,label)}
function fnv(bytes){let a=2166136261;for(const b of bytes)a=Math.imul(a^b,16777619)>>>0;return a}
function tokenArray(raw){
 need(typeof raw==="bigint","not i64 result");
 const value=BigInt.asUintN(64,raw);need(value!==BAD,"semantic reject");
 const len=Number(value/BASE);let payload=value%BASE;
 need(len>=1&&len<=4&&payload<(1n<<BigInt(len*8)),"invalid token shape");
 const out=new Array(len);for(let i=len-1;i>=0;i--){out[i]=Number(payload&255n);payload>>=8n}
 for(let i=0;i<len;i++)need((out[i]&128)===(i+1<len?128:0),"noncanonical continuation");
 need(len===1||(out[0]&127)!==0,"overlong token");return out;
}
function adapter(e){
 return n=>{
  need(typeof n==="number"&&Number.isInteger(n)&&n>=0&&n<=MAX,"outside strict domain");
  return tokenArray(e[PACK](BigInt(n)));
 };
}
function instantiate(bytes){
 const mod=new WebAssembly.Module(bytes);
 const imports=WebAssembly.Module.imports(mod);need(imports.length===0,"unexpected host imports");
 const exports=WebAssembly.Module.exports(mod);
 need(JSON.stringify(exports)===JSON.stringify([{name:"memory",kind:"memory"},{name:"__wasm_call_ctors",kind:"function"},
  {name:PACK,kind:"function"},{name:UNPACK,kind:"function"}]),"exact previous export identity changed");
 const inst=new WebAssembly.Instance(mod,{}),e=inst.exports;
 need(e.memory instanceof WebAssembly.Memory&&typeof e.__wasm_call_ctors==="function"&&e.__wasm_call_ctors.length===0,"memory/ctors");
 e.__wasm_call_ctors();
 need(typeof e[PACK]==="function"&&e[PACK].length===1&&typeof e[UNPACK]==="function"&&e[UNPACK].length===1,"ABI arity");
 return {e,imports,exports,fn:adapter(e)};
}
const clock=()=>performance.now();
function benchmark(fn,values,rounds){
 let checksum=2166136261;
 const start=clock();
 for(let r=0;r<rounds;r++)for(const n of values){
  const arr=fn(n);
  checksum=Math.imul(checksum^arr.length,16777619)>>>0;
  for(let i=0;i<arr.length;i++)checksum=Math.imul(checksum^arr[i],16777619)>>>0;
 }
 return {ms:clock()-start,checksum,calls:values.length*rounds};
}
function main(){
 need(location.protocol==="file:"&&typeof vlq==="function","local-only page and exact helper required");
 const bytes=Uint8Array.from(atob(globalThis.__MODULE_BASE64),c=>c.charCodeAt(0));
 need(bytes.length===2285&&hex(Array.from(bytes.slice(0,8)))==="0061736d01000000","exact module size/header");
 const values=fixture(),probe=128,probeExpected=oracle(probe);
 // First calls: inline JS already parsed; wasm bytes already resident, not transfer or browser startup.
 let t=clock();const jsFirst=vlq(probe),jsCold=clock()-t;
 t=clock();const first=instantiate(bytes),wasmFirst=first.fn(probe),wasmCold=clock()-t;
 need(same(jsFirst,probeExpected)&&same(wasmFirst,probeExpected),"first call mismatch");
 const cachedFresh=[];
 for(let i=0;i<7;i++){t=clock();const fresh=instantiate(bytes),out=fresh.fn(probe);cachedFresh.push(clock()-t);
  need(same(out,probeExpected),"fresh instance mismatch")}
 need(WebAssembly.validate(bytes),"WebAssembly.validate rejected");
 let calls=0,rejections=0,signedMinusOne=0;
 const e=first.e,rows=[];
 function call(fn,n,want){
  const raw=fn(hostU64(n)),actual=validate(raw,want,[],0);calls++;
  if(want===BAD){need(raw===-1n,"sentinel not signed -1n");rejections++;signedMinusOne++}
  return actual;
 }
 for(const v of values){
  const want=oracle(v);need(same(vlq(v),want)&&same(first.fn(v),want),"common domain mismatch");
  const token=BigInt(want.length)*BASE+BigInt("0x"+hex(want));
  const actual=call(e[PACK],BigInt(v),token),decoded=call(e[UNPACK],actual,BigInt(v));
  const len=Number(actual/BASE),payload=actual%BASE;
  rows.push([Number(decoded),payload.toString(16).padStart(len*2,"0")]);
 }
 for(const v of [BigInt(MAX)+1n,BASE,BAD])call(e[PACK],v,BAD);
 for(const [len,payload] of MALFORMED)call(e[UNPACK],BigInt(len)*BASE+BigInt(payload),BAD);
 call(e[UNPACK],BAD,BAD);
 need(calls===1075&&rejections===19&&signedMinusOne===19,"canonical call/reject counts");
 for(const args of [[1n,0n,[],0],[false,0n,[],0],[0n,0n,[1],1],[0n,0n,[false],1]])
  rejected(()=>validate(...args),"bad receipt accepted");
 for(const n of [-1n,1n<<64n,true,false,1,null,"1",new Uint8Array([1])])
  rejected(()=>hostU64(n),"bad host value accepted");
 // Fixed identical input order, alternating sample order, shared output-consuming checksum.
 const warmup=[];
 for(let i=0;i<2;i++)for(const [method,fn] of [["js",vlq],["wasm",first.fn]])warmup.push({method,...benchmark(fn,values,64)});
 const samples=[];
 for(let i=0;i<7;i++){
  const methods=i%2===0?[["js",vlq],["wasm",first.fn]]:[["wasm",first.fn],["js",vlq]];
  for(const [method,fn] of methods)samples.push({pair:i,method,...benchmark(fn,values,256)});
 }
 const c=samples[0].checksum;need(samples.every(s=>s.checksum===c&&s.calls===135168&&Number.isFinite(s.ms)&&s.ms>=0),"warm corpus");
 const warmC=warmup[0].checksum;need(warmup.every(s=>s.checksum===warmC&&s.calls===33792),"warmup corpus");
 let minTick=Infinity,last=clock();
 for(let i=0;i<10000;i++){const now=clock();if(now>last)minTick=Math.min(minTick,now-last);last=now}
 const resources=performance.getEntriesByType("resource");
 need(resources.length===0,"unexpected external page resource");
 receipt.textContent=JSON.stringify({ok:true,scope:"temporary local Chrome headless scalar harness only",
  user_agent:navigator.userAgent,protocol:location.protocol,module_bytes:bytes.length,module_fnv32:fnv(bytes),
  host_imports:first.imports,observed_exports:first.exports,wasm_validate:true,valid_values:rows.length,
  wasm_semantic_calls:calls,semantic_rejections:rejections,signed_minus_one_sentinels:signedMinusOne,
  host_guard_negatives:8,receipt_negatives:4,common_scalar_matches:values.length,rows,
  cold:{already_parsed_js_first_call_ms:jsCold,resident_wasm_first_compile_init_call_ms:wasmCold,
        same_page_fresh_wasm_instances_ms:cachedFresh},warmup,samples,timer_min_observed_tick_ms:Number.isFinite(minTick)?minTick:null,
  external_page_resource_count:resources.length,performance_scope:"microbench only; no full browser startup, transfer, rendering, or product speed claim"});
}
try{main()}catch(e){receipt.textContent=JSON.stringify({ok:false,error:String(e)})}
})();
