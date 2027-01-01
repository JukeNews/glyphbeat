"""Bounded freestanding wasm32 proof for unchanged detached generic scalar code."""
import json,os,platform,re,shutil,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PARENT="ba938fd07166510d5ca065eacd6a9ae834a69572"
PINS={"blood/numeric_u28/run.py":"b93a4abeb96ea3182c667e131a5126c84a579335c7161712471b05a659e4d105",
      "blood/numeric_u28/linuxx64030/linux-profile.json":"5ea738d537bf912708c16ca3cb4d9a34e9c552765e3290456a646b22e790e5c9",
      "blood/numeric_u28/linuxx64030/census_x64.py":"eac18d0f371f056b3527a50dbaa3baa5c2970d721563c855baf8035536e7480c",
      "blood/numeric_u28/wasm030/verify.mjs":"76a0296400dfc2b920afc3ba8345927d68f81b6a18ae0dff24d406b16aa124fc"}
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
def main():
 n,census,native_header=helpers()
 need(platform.system()=="Linux" and platform.machine()=="x86_64" and os.uname().machine=="x86_64" and os.environ.get("RUNNER_ARCH")=="X64","native Linux x64 runner")
 def elf(p):
  with Path(p).open("rb") as f:h=native_header(f.read(64),"linux-x64")
  need(h["machine"]==62,"wrong host tool architecture")
 elf("/proc/self/exe")
 archive,work=map(lambda x:Path(x).resolve(strict=True),sys.argv[1:3])
 need(work.is_dir() and not work.is_relative_to(ROOT),"scratch overlaps checkout")
 values=n.fixture();need(n.digest([[v,n.expected_bytes(v).hex()] for v in values])==n.EXPECTED,"historical scalar oracle identity")
 profile=json.loads((HERE.parent/"linuxx64030/linux-profile.json").read_text())
 tc=work/"toolchain";census(archive,"linux-x64",tc,profile)
 for exe in ("blood","blood-dev"):elf(tc/exe)
 b=tc/"blood";compiler_sha=n.sha(b)
 src=work/"source";src.mkdir();files=("package.blood","main.blood","codec.blood","tests.blood")
 for f in files:
  shutil.copyfile(HERE.parent/f,src/f);need(n.sha(src/f)==n.PINS["blood/numeric_u28/"+f],"staged source pin")
 for f in ("home","tmp","cache"):(work/f).mkdir()
 cc=Path(os.environ["BLOOD_CC"]);ld=Path(os.environ["BLOOD_WASM_LD"]);node=Path(os.environ["NODE_EXE"])
 for p in (cc,ld,node):
  need(p.is_absolute() and p.is_file(),"required stock host tool missing")
  elf(p)
 need(cc.name=="clang-18" and ld.name in ("wasm-ld","wasm-ld-18"),"stock LLVM18 tools required")
 host_hashes={k:n.sha(v) for k,v in (("clang",cc),("wasm_ld",ld),("node",node))}
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin",
      "RUNNER_ARCH":"X64","BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),
      "BLOOD_CC":str(cc),"BLOOD_WASM_LD":str(ld),"BLOOD_PKG_CACHE":str(work/"cache"),
      "BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 versions={"clang":n.run([cc,"--version"],env,src),"wasm_ld":n.run([ld,"--version"],env,src),
           "node":n.run([node,"--version"],env,src)}
 need(re.search(r"clang version 18\.1\.3\b",versions["clang"]) is not None and
      re.search(r"LLD 18\.1\.3\b",versions["wasm_ld"]) is not None,"exact compatible stock LLVM18.1.3 required")
 need(n.run([cc,"-dumpmachine"],env,src).strip().startswith("x86_64") and
      re.search(r"^\s*wasm32\s+-",n.run([cc,"--print-targets"],env,src),re.M) is not None,"wasm32-capable Clang absent")
 need(re.fullmatch(r"v22\.\d+\.\d+\s*",versions["node"]) is not None,"stock Node22 required")
 need(compiler_sha==profile["members"]["blood"]["sha256"] and n.run([b,"--version"],env,src).strip()==profile["banner"],"official compiler identity")
 need(n.run([b,"--frozen","check","--offline"],env,src).strip()=="ok: check","check gate")
 # The official FFI guide specifies that --emit-header roots @exports.
 # There is no independent smoke-main execution or native-suite replay.
 wasm=src/"numeric-component.wasm";hdr=src/"component.h"
 n.run([b,"--frozen","build","--target","wasm32-unknown-unknown","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",wasm],env,src)
 need(wasm.is_file() and not wasm.is_symlink() and hdr.is_file() and not hdr.is_symlink(),"module/header absent")
 need(wasm.stat().st_size>8 and wasm.stat().st_size<=16*1024*1024,"module size bounds")
 with wasm.open("rb") as f:need(f.read(8)==bytes.fromhex("0061736d01000000"),"core wasm magic")
 module_sha=n.sha(wasm);header_sha=n.sha(hdr);header=hdr.read_text()
 for symbol in ("glyphbeat_numeric_u28_pack_v1","glyphbeat_numeric_u28_unpack_v1"):
  need(re.search(r"\buint64_t\s+"+symbol+r"\s*\(\s*uint64_t\s+\w+\s*\)\s*;",header) is not None,"declared u64 ABI: "+symbol)
 t=n.run([node,HERE/"verify.mjs",wasm,host_hashes["node"]],env,src)
 receipt=json.loads(t)
 for name,want in {"fixture_sha256":n.EXPECTED,"valid_values":528,"wasm_calls":1075,
  "semantic_rejections":19,"signed_minus_one_sentinels":19,"host_type_rejections":8,
  "receipt_negative_controls":4,"wasm_validate":True,"host_imports":[],
  "required_i64_boundary":True,"wasm_sha256":module_sha,"wasm_bytes":wasm.stat().st_size,
  "node_sha256":host_hashes["node"],"host_arch":"x64","application_source_opened":False,
  "media_data_read_or_generated":False,"performance_claim":False,"release":False}.items():
  need(name in receipt and type(receipt[name]) is type(want) and receipt[name]==want,"consumer receipt: "+name)
 ex=receipt["observed_exports"]
 need(type(ex) is list and all(type(x) is dict for x in ex) and
      {"glyphbeat_numeric_u28_pack_v1","glyphbeat_numeric_u28_unpack_v1"}<={x["name"] for x in ex if x.get("kind")=="function"},"observed wasm exports")
 need(n.sha(wasm)==module_sha and n.sha(hdr)==header_sha and n.sha(b)==compiler_sha,"module/header/compiler changed")
 for k,v in (("clang",cc),("wasm_ld",ld),("node",node)):need(host_hashes[k]==n.sha(v),"host tool changed: "+k)
 for name,row in profile["members"].items():
  if not name.startswith("std-store/") or row["type"]!="file":continue
  p=tc/name;need(p.is_file() and not p.is_symlink() and p.stat().st_size==row["bytes"] and p.stat().st_mtime_ns==int(row["mtime_ns"]) and n.sha(p)==row["sha256"],"pinned store member changed")
 # Generated target-side outputs, if any, are distinct from the official pinned store.
 added=[]
 for p in sorted((tc/"std-store").rglob("*")):
  name=p.relative_to(tc).as_posix()
  if name not in profile["members"] and p.is_file():
   need(not p.is_symlink(),"unexpected generated store symlink");added.append([name,p.stat().st_size,n.sha(p)])
 for f in files:need(n.sha(src/f)==n.PINS["blood/numeric_u28/"+f],"staged source changed")
 helpers()
 print(json.dumps({"scope":"detached generic scalar wasm proof; no browser/app/music",
   "checkout_commit":os.environ.get("GITHUB_SHA"),"parent":PARENT,"target":"wasm32-unknown-unknown",
   "compiler":profile["banner"],"compiler_sha256":compiler_sha,"archive_sha256":profile["archive_sha256"],
   "store_sha256":profile["store_sha256"],"store_files":profile["store_files"],"store_bytes":profile["store_bytes"],
   "original_store_members_preserved":True,"added_target_store_files":len(added),"added_target_store_digest":n.digest(added),
   "host_tool_versions":{k:v.splitlines()[0] for k,v in versions.items()},"host_tool_sha256":host_hashes,
   "header_sha256":header_sha,"wasm_consumer_receipt":receipt,"new_native_test_runs":0,
   "application_source_opened":False,"media_data_read_or_generated":False,"performance_claim":False,
   "retained_distribution":False,"release":False},sort_keys=True))
if __name__=="__main__":main()
