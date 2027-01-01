"""New detached generic unsigned numerical codec; no media or application code."""
import ctypes,hashlib,json,os,platform,re,shutil,struct,subprocess,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
PARENT="e2a1d7259f998859a89c61570007585e80c70ee4"
PINS={
 "blood/numeric_u28/codec.blood": "8bab9b89c4bcdded11f001fb24ed2b27b09903ff33e0fd9e956cf2eb4d15297c",
 "blood/numeric_u28/main.blood": "d6cb2a3f1083a4683a251230edb3f688a5b136cb64deab45001637105f4634ce",
 "blood/numeric_u28/package.blood": "f8b133eadb020917251ddf6154690066288c8a3f5060088cb4e3287b4c5d0f7d",
 "blood/numeric_u28/tests.blood": "d39fef11eb6974c34f8b5adf09b2f1d0463584330b3b4aeeb2a261f9b396e9b2",
 "blood/numeric_u28/toolchain/PORTKIT-SOURCE-LICENSE.txt": "78fefd8c43863fbf2f9e37f40c163fe71b9c03beea7d7868e9b54700f6e1a3e4",
 "blood/numeric_u28/toolchain/census_arm.py": "60fb933453a9d5e0dddef6c6349734ef1daa0e4cd1d1b2b02d1ecc499ffe72b6",
 "blood/numeric_u28/toolchain/mac-profile.json": "a25e76cded1ee90cf50364f675d44f30746fefb97f9e50693d2198a811db0fad"
}
EXPECTED="19e8a5ae29c34696423d9da59574ee4ab3e1fe7dd6fe699f45d806ab0e38185f"
MAX=(1<<28)-1
BAD=(1<<64)-1
BASE=1<<32
BOUNDARIES=[0,1,126,127,128,129,16382,16383,16384,16385,2097150,2097151,2097152,2097153,MAX-1,MAX]
MALFORMED=[[0,0],[5,0],[1,128],[1,256],[2,32768],[2,33152],[2,256],[2,65536],[3,8421632],[3,8454144],[3,8487296],[3,16777216],[4,2155970816],[4,2172715008],[4,2172748160]]
def need(ok,why):
 if not ok:raise RuntimeError(why)
def sha(p):
 with Path(p).open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def digest(rows):
 return hashlib.sha256(json.dumps(rows,separators=(",",":")).encode("ascii")).hexdigest()
def check_pins():
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and sha(p)==h,"source changed: "+n)
def run(argv,env,cwd,timeout=300):
 r=subprocess.run([str(x) for x in argv],env=env,cwd=cwd,capture_output=True,timeout=timeout)
 t=(r.stdout+r.stderr).decode("utf8","strict");print(t,end="",flush=True);need(r.returncode==0,"command failed")
 return t
def arm(p,kind):
 p=Path(p)
 with p.open("rb") as f:b=f.read(32)
 need(len(b)==32 and b[:4]==bytes.fromhex("cffaedfe") and struct.unpack_from("<I",b,4)[0]==0x0100000c and struct.unpack_from("<I",b,12)[0]==kind,"wrong Mach-O")
 need(run(["/usr/bin/lipo","-archs",p],os.environ.copy(),p.parent).strip()=="arm64","not thin arm64")
def fixture():
 values=BOUNDARIES.copy();seed=0x0A17F3
 for _ in range(512):
  seed=(1664525*seed+1013904223)&MAX;values.append(seed)
 need(len(values)==len(set(values))==528,"nonunique fixture")
 return values
def expected_bytes(n):
 # Independent arithmetic oracle: does not invoke the Blood encoder or decoder.
 parts=[]
 while True:
  n,r=divmod(n,128);parts.insert(0,r)
  if n==0:break
 return bytes(x+(128 if i+1<len(parts) else 0) for i,x in enumerate(parts))
def validate(actual,want,t1,t2):
 need(type(actual) is int and actual==want and type(t1) is int and type(t2) is int and t1==0 and t2==0,"native value or trap mismatch")
def host_u64(n):
 if type(n) is not int or not 0<=n<=BAD:raise ValueError("outside u64")
 return n
def main():
 need(platform.system()=="Darwin" and platform.machine()=="arm64" and os.environ.get("RUNNER_ARCH")=="ARM64","need native macOS ARM64 runner")
 trans=subprocess.run(["/usr/sbin/sysctl","-in","sysctl.proc_translated"],capture_output=True,text=True);need(trans.returncode==0 and trans.stdout.strip() in ("","0"),"translated or unknown")
 archive,work=map(lambda x:Path(x).resolve(),sys.argv[1:3]);need(work.is_dir() and not work.is_relative_to(ROOT),"scratch overlaps checkout")
 check_pins()
 sys.path.insert(0,str(HERE/"toolchain"))
 from census_arm import census
 values=fixture();expected=[[n,expected_bytes(n).hex()] for n in values];need(digest(expected)==EXPECTED,"oracle fixture identity")
 for args in [(1,0,0,0),(False,0,0,0),(0,0,1,0),(0,0,0,1)]:
  try:validate(*args)
  except RuntimeError:pass
  else:raise RuntimeError("bad native receipt accepted")
 invalid_host=[-1,1<<64,True,False,1.0,None,"1",b"1"]
 for n in invalid_host:
  try:host_u64(n)
  except ValueError:pass
  else:raise RuntimeError("non-u64 accepted")
 profile=json.loads((HERE/"toolchain/mac-profile.json").read_text())
 tc=work/"toolchain";census(archive,"macos-arm64",tc,profile)
 for n in ("blood","blood-dev"):
  p=tc/n;arm(p,2);run(["/usr/bin/codesign","--verify","--strict",p],os.environ.copy(),work)
 src=work/"source";src.mkdir()
 files=("package.blood","main.blood","codec.blood","tests.blood")
 for n in files:shutil.copyfile(HERE/n,src/n)
 for n in ("home","tmp","cache"):(work/n).mkdir()
 cc=Path(os.environ["BLOOD_CC"]);sdk=Path(os.environ["SDKROOT"]);developer=Path(os.environ["DEVELOPER_DIR"])
 need(cc.is_absolute() and cc.is_file() and sdk.is_absolute() and sdk.is_dir() and developer.is_absolute() and developer.is_dir(),"stock Xcode tools missing")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin:/usr/sbin","SDKROOT":str(sdk),"DEVELOPER_DIR":str(developer),"BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 need(re.search(r"Apple clang version (1[789]|[2-9][0-9])\.",run([cc,"--version"],env,src)) is not None,"Apple clang 17+ required")
 need(run([cc,"-dumpmachine"],env,src).strip().startswith(("arm64-","aarch64-")),"wrong clang target")
 b=tc/"blood";compiler_sha=sha(b);need(compiler_sha==profile["members"]["blood"]["sha256"] and run([b,"--version"],env,src).strip()==profile["banner"],"compiler identity")
 for args in (["check","--offline"],["--frozen","check","--offline"]):
  need(run([b,*args],env,src).strip()=="ok: check","check gate failed")
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([b,"--frozen","test","--engine",engine,mode,"--offline"],env,src)
  need(re.findall(r"picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",t)==[("4","4","4","0","0","0")],"incomplete suite")
 exe=src/"numeric-smoke";run([b,"--frozen","build","--emit","exe","--release","--offline","-o",exe],env,src);arm(exe,2)
 need(run([exe],env,src)=="Synthetic unsigned numerical codec only.\n","smoke differs")
 dll=src/"component.so";hdr=src/"component.h"
 run([b,"--frozen","build","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",dll],env,src);arm(dll,6)
 product_sha=sha(dll);header=hdr.read_text()
 symbols=("glyphbeat_numeric_u28_pack_v1","glyphbeat_numeric_u28_unpack_v1")
 for name in symbols:need(re.search(r"\buint64_t\s+"+name+r"\s*\(\s*uint64_t\s+\w+\s*\)\s*;",header) is not None,"generated ABI missing "+name)
 lib=ctypes.CDLL(str(dll))
 for name in symbols:
  fn=getattr(lib,name);fn.argtypes=[ctypes.c_uint64];fn.restype=ctypes.c_uint64
 for name in ("blood_thread_enter","blood_last_trap_code","blood_cdylib_last_trap"):
  fn=getattr(lib,name);fn.argtypes=[];fn.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 pack,unpack=(getattr(lib,n) for n in symbols);native_calls=0;rows=[]
 need(lib.blood_thread_enter()==0,"thread entry refused")
 def call(fn,n,want):
  nonlocal native_calls
  actual=fn(host_u64(n));validate(actual,want,lib.blood_last_trap_code(),lib.blood_cdylib_last_trap());native_calls+=1
  return actual
 try:
  for n in values:
   want=expected_bytes(n);token=len(want)*BASE+int.from_bytes(want,"big")
   found=call(pack,n,token);decoded=call(unpack,found,n)
   count=found//BASE;payload=found%BASE
   rows.append([decoded,payload.to_bytes(count,"big").hex()])
  for n in (MAX+1,BASE,BAD):call(pack,n,BAD)
  for length,payload in MALFORMED:call(unpack,length*BASE+payload,BAD)
  call(unpack,BAD,BAD)
 finally:lib.blood_thread_leave()
 need(native_calls==1075 and digest(rows)==EXPECTED,"native corpus differs")
 need(sha(dll)==product_sha and sha(b)==compiler_sha,"native binary or compiler changed")
 for name,h in profile["members"].items():
  if not name.startswith("std-store/") or h["type"]!="file":continue
  p=tc/name;need(p.stat().st_size==h["bytes"] and p.stat().st_mtime_ns==int(h["mtime_ns"]) and sha(p)==h["sha256"],"store changed")
 for n in files:need(sha(src/n)==PINS["blood/numeric_u28/"+n],"staged source changed")
 check_pins()
 print(json.dumps({"scope":"new detached generic unsigned numerical codec only","new_experiment":True,"existing_glyphbeat_integration":False,"media_encoding_proven":False,"parent":PARENT,"checkout_commit":os.environ.get("GITHUB_SHA"),"compiler":profile["banner"],"compiler_sha256":compiler_sha,"archive":profile["archive_sha256"],"store":profile["store_sha256"],"host":platform.machine(),"translated":False,"actual_native_macos_arm64":True,"suite_runs":3,"suite_each":4,"valid_values":528,"native_calls":native_calls,"native_semantic_rejections":19,"host_type_rejections":8,"receipt_negative_controls":4,"both_trap_queries_checked":True,"fixture_sha256":digest(rows),"product_sha256":product_sha,"header_sha256":sha(hdr),"smoke_sha256":sha(exe),"application_source_opened":False,"media_data_read_or_generated":False,"release":False},sort_keys=True))
if __name__=="__main__":main()
