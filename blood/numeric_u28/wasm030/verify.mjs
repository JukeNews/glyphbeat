// Detached generic numerical component only. No application code, media, or network.
import { readFileSync, realpathSync } from "node:fs";
import { createHash } from "node:crypto";
const PACK = "glyphbeat_numeric_u28_pack_v1";
const UNPACK = "glyphbeat_numeric_u28_unpack_v1";
const BASE = 1n << 32n, BAD = (1n << 64n) - 1n, MAX = (1 << 28) - 1;
const EXPECTED = "19e8a5ae29c34696423d9da59574ee4ab3e1fe7dd6fe699f45d806ab0e38185f";
const BOUNDARIES = [0,1,126,127,128,129,16382,16383,16384,16385,2097150,2097151,2097152,2097153,MAX-1,MAX];
const MALFORMED = [[0,0],[5,0],[1,128],[1,256],[2,32768],[2,33152],[2,256],[2,65536],[3,8421632],[3,8454144],[3,8487296],[3,16777216],[4,2155970816],[4,2172715008],[4,2172748160]];
function need(ok, label) { if (!ok) throw new Error(label); }
function sha(b) { return createHash("sha256").update(b).digest("hex"); }
function digest(rows) { return sha(JSON.stringify(rows)); }
function fixture() {
  const out = BOUNDARIES.slice();
  let seed = 0x0A17F3;
  for (let i=0;i<512;i++) {
    seed = (Math.imul(seed,1664525)+1013904223)&MAX;
    out.push(seed);
  }
  need(out.length===528 && new Set(out).size===528,"fixture count");
  return out;
}
function oracleBytes(n) {
  const groups=[];
  do { const r=n%128; groups.unshift(r); n=Math.floor(n/128); } while(n!==0);
  return Buffer.from(groups.map((v,i)=>v+(i+1<groups.length?128:0)));
}
function hostU64(value) {
  need(typeof value==="bigint" && value>=0n && value<=BAD,"input outside exact unsigned u64");
  return value;
}
function validate(raw, want, traps, expectedCount) {
  need(typeof raw==="bigint" && typeof want==="bigint" && BigInt.asUintN(64,raw)===want,"wasm u64 result mismatch");
  need(Array.isArray(traps) && traps.length===expectedCount &&
       traps.every(v=>typeof v==="number" && Number.isInteger(v) && v===0),"trap receipt mismatch");
  return BigInt.asUintN(64,raw);
}
function rejected(fn, label) {
  let ok=false;
  try { fn(); } catch { ok=true; }
  need(ok,label);
}
function main() {
  need(process.argv.length===4,"module path and expected Node SHA");
  const [path,nodeSha] = process.argv.slice(2);
  need(process.platform==="linux" && process.arch==="x64" && process.env.RUNNER_ARCH==="X64","native x64 JS host required");
  const actualNode=realpathSync("/proc/self/exe");
  need(sha(readFileSync(actualNode))===nodeSha && realpathSync(process.execPath)===actualNode,"actual JS host identity");
  const bytes=readFileSync(path), binarySha=sha(bytes);
  need(bytes.subarray(0,8).equals(Buffer.from("0061736d01000000","hex")) &&
       WebAssembly.validate(bytes),"not a validated core wasm module");
  const mod=new WebAssembly.Module(bytes);
  const imports=WebAssembly.Module.imports(mod);
  need(imports.length===0,"host imports forbidden");
  const exports=WebAssembly.Module.exports(mod);
  const names=exports.map(x=>x.name);
  need(new Set(names).size===names.length,"duplicate module export");
  const domain=exports.filter(x=>x.name.startsWith("glyphbeat_")).map(x=>x.name).sort();
  need(JSON.stringify(domain)===JSON.stringify([PACK,UNPACK].sort()),"unexpected/missing component export");
  need(!names.includes("main") && !names.includes("_start"),"standalone smoke entry unexpectedly exported");
  need(exports.find(x=>x.name===PACK)?.kind==="function" && exports.find(x=>x.name===UNPACK)?.kind==="function","component export kind");
  const instance=new WebAssembly.Instance(mod,{});
  const e=instance.exports;
  need(e.memory instanceof WebAssembly.Memory,"documented memory export absent");
  if ("__wasm_call_ctors" in e) {
    need(typeof e.__wasm_call_ctors==="function" && e.__wasm_call_ctors.length===0,"ctor signature");
    e.__wasm_call_ctors();
  }
  for (const symbol of [PACK,UNPACK]) need(typeof e[symbol]==="function" && e[symbol].length===1,"component arity");
  const checks=["blood_last_trap_code","blood_cdylib_last_trap"].filter(n=>n in e);
  for(const n of checks) need(typeof e[n]==="function" && e[n].length===0,"trap query arity");
  const fixtureValues=fixture();
  need(digest(fixtureValues.map(n=>[n,oracleBytes(n).toString("hex")]))===EXPECTED,"independent oracle identity");
  const controls=[
    [1n,0n,[],0],[false,0n,[],0],[0n,0n,[1],1],[0n,0n,[false],1]
  ];
  for(const args of controls)rejected(()=>validate(...args),"bad receipt accepted");
  for(const bad of [-1n,1n<<64n,true,false,1,null,"1",new Uint8Array([1])])
    rejected(()=>hostU64(bad),"bad host value accepted");
  let calls=0,semRejects=0,rawMinusOne=0;
  const rows=[];
  function call(fn,n,want) {
    // Any escaping trap/exception ends this proof; do not continue using instance.
    const raw=fn(hostU64(n));
    const observed=validate(raw,want,checks.map(x=>e[x]()),checks.length);
    calls++;
    if(want===BAD) {
      semRejects++;
      need(raw===-1n,"all-ones u64 did not cross as signed -1n");
      rawMinusOne++;
    }
    return observed;
  }
  for(const n of fixtureValues) {
    const want=oracleBytes(n);
    const token=BigInt(want.length)*BASE+BigInt("0x"+want.toString("hex"));
    const actual=call(e[PACK],BigInt(n),token);
    const decoded=call(e[UNPACK],actual,BigInt(n));
    const len=Number(actual/BASE),payload=actual%BASE;
    need(len>=1 && len<=4 && payload < (1n<<BigInt(8*len)),"invalid returned length/payload");
    const hex=payload.toString(16).padStart(len*2,"0");
    rows.push([Number(decoded),hex]);
  }
  for(const v of [BigInt(MAX)+1n,BASE,BAD])call(e[PACK],v,BAD);
  for(const [len,payload] of MALFORMED)call(e[UNPACK],BigInt(len)*BASE+BigInt(payload),BAD);
  call(e[UNPACK],BAD,BAD);
  need(calls===1075 && semRejects===19 && rawMinusOne===19 && digest(rows)===EXPECTED,"wasm corpus differs");
  need(sha(readFileSync(path))===binarySha && sha(readFileSync(actualNode))===nodeSha,"module/host changed");
  console.log(JSON.stringify({scope:"detached generic scalar only; Node V8 core wasm, not app/browser integration",
     fixture_sha256:digest(rows),valid_values:rows.length,wasm_calls:calls,semantic_rejections:semRejects,
     signed_minus_one_sentinels:rawMinusOne,host_type_rejections:8,receipt_negative_controls:controls.length,
     wasm_validate:true,host_imports:imports,observed_exports:exports,
     observed_trap_queries:checks,required_i64_boundary:true,wasm_sha256:binarySha,wasm_bytes:bytes.length,
     node:process.versions.node,v8:process.versions.v8,node_sha256:nodeSha,host_arch:process.arch,
     application_source_opened:false,media_data_read_or_generated:false,performance_claim:false,release:false}));
}
main();
