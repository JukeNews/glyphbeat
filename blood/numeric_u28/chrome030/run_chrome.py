"""One bounded local headless Chrome scalar wasm gate; no application, media, or site."""
import base64,html.parser,json,math,os,platform,re,shutil,statistics,subprocess,sys,time
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PARENT="08fdad23bb3691e3b029d0d9fc75759f4f870eed"
MODULE_SHA="05d63b59a47ddb3ff81ec49da51df9f7be28d6f59b66c87153e172ef38a9c163"
HEADER_SHA="dca18b77af6607a2d6e7050176aa7144d5c3a159787f1ad2fedf8420c4cf4215"
PINS={"blood/numeric_u28/run.py":"b93a4abeb96ea3182c667e131a5126c84a579335c7161712471b05a659e4d105",
      "blood/numeric_u28/linuxx64030/linux-profile.json":"5ea738d537bf912708c16ca3cb4d9a34e9c552765e3290456a646b22e790e5c9",
      "blood/numeric_u28/linuxx64030/census_x64.py":"eac18d0f371f056b3527a50dbaa3baa5c2970d721563c855baf8035536e7480c",
      "blood/numeric_u28/wasm030/verify.mjs":"76a0296400dfc2b920afc3ba8345927d68f81b6a18ae0dff24d406b16aa124fc",
      "blood/numeric_u28/wasm030/run_wasm.py":"8beb94e6fdefc5c5ff4ba304c965d7934931358aad5b4e7da055a8757bba7bd4",
      "blood/numeric_u28/chrome030/legacy_scalar.js":"137a0cdc0ab542f2a01c97edf362b6e1f885f493421bdb39d5f1df8a2b172a1f",
      "blood/numeric_u28/chrome030/verify.js":"557d921fdb1a13587bb6e60657f37c61fa1228a9a8ad97a6343f1c2f893d631d"}
def need(ok,why):
 if not ok:raise RuntimeError(why)
def helpers():
 sys.path.insert(0,str(HERE.parent))
 import run as n
 for name,want in PINS.items():
  p=ROOT/name;need(p.is_file() and not p.is_symlink() and n.sha(p)==want,"source pin: "+name)
 n.check_pins()
 sys.path.insert(0,str(HERE.parent/"linuxx64030"))
 from census_x64 import census,native_header
 return n,census,native_header
def fnv(data):
 v=2166136261
 for b in data:v=((v^b)*16777619)&0xffffffff
 return v
def bench_checksum(values,n,rounds):
 v=2166136261
 arrs=[bytes((len(n.expected_bytes(x)),))+n.expected_bytes(x) for x in values]
 for _ in range(rounds):
  for row in arrs:
   for b in row:v=((v^b)*16777619)&0xffffffff
 return v
class ReceiptParser(html.parser.HTMLParser):
 def __init__(self):super().__init__(convert_charrefs=True);self.count=0;self.active=False;self.fragments=[]
 def handle_starttag(self,tag,attrs):
  if tag=="pre" and dict(attrs).get("id")=="receipt":
   self.count+=1;self.active=True
 def handle_endtag(self,tag):
  if tag=="pre" and self.active:self.active=False
 def handle_data(self,data):
  if self.active:self.fragments.append(data)
def main():
 n,census,native_header=helpers()
 need(platform.system()=="Linux" and platform.machine()=="x86_64" and os.uname().machine=="x86_64" and os.environ.get("RUNNER_ARCH")=="X64","native Linux x64 runner")
 def elf(p):
  with Path(p).open("rb") as f:h=native_header(f.read(64),"linux-x64")
  need(h["machine"]==62,"wrong host tool architecture")
 elf("/proc/self/exe")
 archive,work=map(lambda x:Path(x).resolve(strict=True),sys.argv[1:3])
 need(work.is_dir() and not work.is_relative_to(ROOT),"scratch overlaps checkout")
 values=n.fixture();expected=[[v,n.expected_bytes(v).hex()] for v in values]
 need(n.digest(expected)==n.EXPECTED,"prior scalar oracle identity")
 profile=json.loads((HERE.parent/"linuxx64030/linux-profile.json").read_text())
 tc=work/"toolchain";census(archive,"linux-x64",tc,profile)
 for exe in ("blood","blood-dev"):elf(tc/exe)
 b=tc/"blood";compiler_sha=n.sha(b)
 src=work/"source";src.mkdir();files=("package.blood","main.blood","codec.blood","tests.blood")
 for f in files:
  shutil.copyfile(HERE.parent/f,src/f);need(n.sha(src/f)==n.PINS["blood/numeric_u28/"+f],"staged source pin")
 for f in ("home","tmp","cache","xdg","browser-profile"):(work/f).mkdir(mode=0o700)
 cc=Path(os.environ["BLOOD_CC"]);ld=Path(os.environ["BLOOD_WASM_LD"])
 chrome=Path("/opt/google/chrome/chrome")
 for p in (cc,ld,chrome):
  need(p.is_absolute() and p.is_file(),"required stock host tool missing")
  elf(p)
 need(cc.name=="clang-18" and ld.name in ("wasm-ld","wasm-ld-18"),"stock LLVM18 tools required")
 host_hashes={k:n.sha(v) for k,v in (("clang",cc),("wasm_ld",ld),("chrome",chrome))}
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin","LANG":"C.UTF-8",
      "XDG_RUNTIME_DIR":str(work/"xdg"),"RUNNER_ARCH":"X64","BLOOD_TOOLCHAIN":"local",
      "BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_WASM_LD":str(ld),
      "BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 versions={"clang":n.run([cc,"--version"],env,src),"wasm_ld":n.run([ld,"--version"],env,src),
           "chrome":n.run([chrome,"--version"],env,src)}
 need(re.search(r"clang version 18\.1\.3\b",versions["clang"]) is not None and
      re.search(r"LLD 18\.1\.3\b",versions["wasm_ld"]) is not None,"exact compatible stock LLVM18.1.3 required")
 need(n.run([cc,"-dumpmachine"],env,src).strip().startswith("x86_64") and
      re.search(r"^\s*wasm32\s+-",n.run([cc,"--print-targets"],env,src),re.M) is not None,"wasm-capable Clang absent")
 chrome_major=re.search(r"\bGoogle Chrome (\d+)\.",versions["chrome"])
 need(chrome_major is not None,"stock Chrome executable version unavailable")
 need(compiler_sha==profile["members"]["blood"]["sha256"] and n.run([b,"--version"],env,src).strip()==profile["banner"],"official compiler identity")
 need(n.run([b,"--frozen","check","--offline"],env,src).strip()=="ok: check","check gate")
 # Exactly the preceding green Node/V8 wasm module recipe; no native or Node replay.
 wasm=src/"numeric-component.wasm";hdr=src/"component.h"
 n.run([b,"--frozen","build","--target","wasm32-unknown-unknown","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",wasm],env,src)
 need(wasm.is_file() and not wasm.is_symlink() and hdr.is_file() and not hdr.is_symlink(),"module/header absent")
 module_bytes=wasm.read_bytes()
 need(len(module_bytes)==2285 and n.sha(wasm)==MODULE_SHA and n.sha(hdr)==HEADER_SHA,"prior green module/header not byte-identical")
 need(module_bytes[:8]==bytes.fromhex("0061736d01000000"),"core wasm magic")
 payload=base64.b64encode(module_bytes).decode("ascii")
 legacy=(HERE/"legacy_scalar.js").read_text();verify=(HERE/"verify.js").read_text()
 need("</script" not in legacy.lower() and "</script" not in verify.lower(),"unexpected script boundary")
 page=work/"scalar proof ü.html"
 csp="default-src 'none'; script-src 'unsafe-inline' 'wasm-unsafe-eval'; connect-src 'none'; base-uri 'none'; form-action 'none'"
 inline="globalThis.__MODULE_BASE64="+json.dumps(payload)+";"
 page.write_text("<!doctype html><html><head><meta charset='utf-8'><meta http-equiv='Content-Security-Policy' content=\""+csp+"\"></head><body><pre id='receipt'>NOT RUN</pre><script>\n"+inline+"\n"+legacy+"\n"+verify+"\n</script></body></html>",encoding="utf-8")
 need(base64.b64decode(payload,validate=True)==module_bytes and inline in page.read_text(),"inline module byte identity")
 page_sha=n.sha(page)
 # Installed Chrome, local file only; fresh profile, browser sandbox remains enabled.
 cmd=[str(chrome),"--headless=new","--dump-dom","--no-first-run","--no-default-browser-check",
      "--disable-background-networking","--disable-component-update","--disable-default-apps",
      "--disable-sync","--disable-extensions","--disable-gpu","--disable-dev-shm-usage",
      "--disable-features=OptimizationHints,MediaRouter","--host-resolver-rules=MAP * ~NOTFOUND",
      "--user-data-dir="+str(work/"browser-profile"),page.as_uri()]
 proc=subprocess.Popen(cmd,cwd=work,env=env,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
 observed=False
 try:
  deadline=time.monotonic()+5
  while proc.poll() is None and time.monotonic()<deadline:
   try:
    ep=Path("/proc")/str(proc.pid)/"exe"
    if os.path.samefile(ep,chrome):
     observed=n.sha(ep)==host_hashes["chrome"]
     if observed:break
   except (OSError,FileNotFoundError):pass
   time.sleep(0.02)
  try:out,err=proc.communicate(timeout=120)
  except subprocess.TimeoutExpired:
   proc.kill();out,err=proc.communicate();raise RuntimeError("headless Chrome timeout")
 finally:
  if proc.poll() is None:proc.kill();proc.wait()
 if proc.returncode!=0 or not observed:
  print(err.decode("utf-8","replace")[-3000:],flush=True)
 need(proc.returncode==0 and observed,"actual Chrome process failed or identity unobserved")
 parser=ReceiptParser();parser.feed(out.decode("utf-8","strict"));need(parser.count==1 and not parser.active,"browser receipt absent")
 r=json.loads("".join(parser.fragments))
 need(type(r) is dict and r.get("ok") is True,"browser receipt failed: "+str(r.get("error")))
 for k,w in {"protocol":"file:","module_bytes":2285,"module_fnv32":fnv(module_bytes),"host_imports":[],
  "wasm_validate":True,"valid_values":528,"wasm_semantic_calls":1075,"semantic_rejections":19,
  "signed_minus_one_sentinels":19,"host_guard_negatives":8,"receipt_negatives":4,"common_scalar_matches":528,
  "external_page_resource_count":0}.items():
  need(k in r and type(r[k]) is type(w) and r[k]==w,"browser receipt: "+k)
 want_exports=[{"name":"memory","kind":"memory"},{"name":"__wasm_call_ctors","kind":"function"},
   {"name":"glyphbeat_numeric_u28_pack_v1","kind":"function"},{"name":"glyphbeat_numeric_u28_unpack_v1","kind":"function"}]
 need(r["observed_exports"]==want_exports,"browser export identity")
 ua=r.get("user_agent","");need(isinstance(ua,str) and re.search(r"HeadlessChrome/"+chrome_major.group(1)+r"\.",ua) is not None,"actual browser identity")
 rows=r["rows"];need(type(rows) is list and rows==expected and n.digest(rows)==n.EXPECTED,"actual browser scalar fixture differs")
 def number(v):return type(v) in (int,float) and math.isfinite(v) and v>=0
 samples=r["samples"];warm=r["warmup"]
 expected_warm=bench_checksum(values,n,64);expected_sample=bench_checksum(values,n,256)
 need(type(warm) is list and len(warm)==4,"warmup count")
 for i,s in enumerate(warm):
  need(s["method"]==("js","wasm")[i%2] and type(s["checksum"]) is int and s["checksum"]==expected_warm and s["calls"]==33792 and number(s["ms"]),"warmup receipt")
 need(type(samples) is list and len(samples)==14,"paired sample count")
 for i,s in enumerate(samples):
  pair=i//2;order=("js","wasm") if pair%2==0 else ("wasm","js")
  need(s["pair"]==pair and s["method"]==order[i%2] and type(s["checksum"]) is int and
       s["checksum"]==expected_sample and s["calls"]==135168 and number(s["ms"]),"sample receipt")
 cold=r["cold"];need(number(cold["already_parsed_js_first_call_ms"]) and number(cold["resident_wasm_first_compile_init_call_ms"]) and
      len(cold["same_page_fresh_wasm_instances_ms"])==7 and all(number(v) for v in cold["same_page_fresh_wasm_instances_ms"]),"cold receipt")
 tick=r.get("timer_min_observed_tick_ms");need(tick is None or number(tick),"timer receipt")
 stats={}
 for method in ("js","wasm"):
  z=[s["ms"] for s in samples if s["method"]==method]
  stats[method]={"median_ms":statistics.median(z),"min_ms":min(z),"max_ms":max(z),"per_sample_ms":z,"calls_each":135168}
 need(n.sha(page)==page_sha and n.sha(wasm)==MODULE_SHA and n.sha(hdr)==HEADER_SHA and n.sha(b)==compiler_sha,"page/module/tool changed")
 for k,v in (("clang",cc),("wasm_ld",ld),("chrome",chrome)):need(host_hashes[k]==n.sha(v),"host tool changed: "+k)
 for name,row in profile["members"].items():
  if not name.startswith("std-store/") or row["type"]!="file":continue
  p=tc/name;need(p.is_file() and not p.is_symlink() and p.stat().st_size==row["bytes"] and p.stat().st_mtime_ns==int(row["mtime_ns"]) and n.sha(p)==row["sha256"],"pinned store member changed")
 for f in files:need(n.sha(src/f)==n.PINS["blood/numeric_u28/"+f],"staged source changed")
 helpers()
 del r["rows"]
 print(json.dumps({"scope":"detached generic scalar in temporary local headless Chrome; no app/browser site integration",
  "checkout_commit":os.environ.get("GITHUB_SHA"),"parent":PARENT,"compiler":profile["banner"],"archive_sha256":profile["archive_sha256"],
  "compiler_sha256":compiler_sha,"store_sha256":profile["store_sha256"],"store_files":profile["store_files"],
  "wasm_sha256":MODULE_SHA,"wasm_bytes":len(module_bytes),"header_sha256":HEADER_SHA,"byte_identical_prior_wasm":True,
  "actual_chrome_process_observed":observed,"chrome_version":versions["chrome"].strip(),
  "host_tool_sha256":host_hashes,"legacy_helper_source_main":"e2a1d7259f998859a89c61570007585e80c70ee4",
  "legacy_helper_source_blob":"fb8021edd4ff0131d09fb0409b641848be28f219","legacy_helper_sha256":PINS["blood/numeric_u28/chrome030/legacy_scalar.js"],
  "fixture_sha256":n.EXPECTED,"temporary_local_page_sha256":page_sha,"browser_receipt":r,
  "warm_summary":stats,"no_native_or_node_replay":True,"application_source_opened":False,"media_data_read_or_generated":False,
  "release":False,"retained_distribution":False,"product_speedup_claim":False},sort_keys=True))
if __name__=="__main__":main()
