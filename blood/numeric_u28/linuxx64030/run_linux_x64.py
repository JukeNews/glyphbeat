"""Native Linux x86_64 validation of unchanged detached generic numerical codec."""
import ctypes,json,os,platform,re,shutil,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PARENT="66050878a11bef60beaee4257a7fa883d5385543"
PINS={"blood/numeric_u28/run.py":"b93a4abeb96ea3182c667e131a5126c84a579335c7161712471b05a659e4d105",
      "blood/numeric_u28/linuxx64030/linux-profile.json":"5ea738d537bf912708c16ca3cb4d9a34e9c552765e3290456a646b22e790e5c9",
      "blood/numeric_u28/linuxx64030/census_x64.py":"eac18d0f371f056b3527a50dbaa3baa5c2970d721563c855baf8035536e7480c"}
def need(ok,why):
 if not ok:raise RuntimeError(why)
def helpers():
 sys.path.insert(0,str(HERE.parent))
 import run as numeric
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and numeric.sha(p)==h,"source changed: "+n)
 numeric.check_pins()
 sys.path.insert(0,str(HERE))
 from census_x64 import census,native_header
 return numeric,census,native_header
class DlInfo(ctypes.Structure):
 _fields_=[("dli_fname",ctypes.c_char_p),("dli_fbase",ctypes.c_void_p),
           ("dli_sname",ctypes.c_char_p),("dli_saddr",ctypes.c_void_p)]
def main():
 n,census,native_header=helpers()
 need(platform.system()=="Linux" and platform.machine()=="x86_64" and os.uname().machine=="x86_64" and os.environ.get("RUNNER_ARCH")=="X64","native Linux x86_64 required")
 def elf(p,shared=False):
  with Path(p).open("rb") as f:h=native_header(f.read(64),"linux-x64")
  need(h["machine"]==62 and (not shared or h["type"]==3),"wrong ELF role/architecture")
 caller=Path("/proc/self/exe");elf(caller);caller_sha=n.sha(caller)
 archive,work=map(lambda x:Path(x).resolve(),sys.argv[1:3])
 need(work.is_dir() and not work.is_relative_to(ROOT),"scratch overlaps checkout")
 values=n.fixture();expected=[[v,n.expected_bytes(v).hex()] for v in values]
 need(n.digest(expected)==n.EXPECTED,"oracle identity")
 for args in [(1,0,0,0),(False,0,0,0),(0,0,1,0),(0,0,0,1)]:
  try:n.validate(*args)
  except RuntimeError:pass
  else:raise RuntimeError("bad native receipt accepted")
 host_rejections=0
 for v in [-1,1<<64,True,False,1.0,None,"1",b"1"]:
  try:n.host_u64(v)
  except ValueError:host_rejections+=1
  else:raise RuntimeError("non-u64 accepted")
 profile=json.loads((HERE/"linux-profile.json").read_text())
 tc=work/"toolchain";census(archive,"linux-x64",tc,profile)
 for exe in ("blood","blood-dev"):elf(tc/exe)
 src=work/"source";src.mkdir();files=("package.blood","main.blood","codec.blood","tests.blood")
 for f in files:shutil.copyfile(HERE.parent/f,src/f)
 for f in ("home","tmp","cache"):(work/f).mkdir()
 cc=Path(os.environ["BLOOD_CC"]);need(cc.is_absolute() and cc.is_file(),"absolute stock Clang required")
 env={"HOME":str(work/"home"),"TMPDIR":str(work/"tmp"),"PATH":str(cc.parent)+":/usr/bin:/bin","BLOOD_TOOLCHAIN":"local","BLOOD_STD_STORE":str(tc/"std-store"),"BLOOD_CC":str(cc),"BLOOD_PKG_CACHE":str(work/"cache"),"BLOOD_OFFLINE":"1","BLOOD_NO_VERDICT_CACHE":"1","SOURCE_DATE_EPOCH":"0"}
 ver=n.run([cc,"--version"],env,src)
 need(re.search(r"clang version 18\.",ver) is not None and n.run([cc,"-dumpmachine"],env,src).strip().startswith("x86_64"),"stock x86_64 Clang18 required")
 b=tc/"blood";compiler_sha=n.sha(b);need(compiler_sha==profile["members"]["blood"]["sha256"] and n.run([b,"--version"],env,src).strip()==profile["banner"],"compiler identity")
 for args in (["check","--offline"],["--frozen","check","--offline"]):
  need(n.run([b,*args],env,src).strip()=="ok: check","check gate failed")
 for eng,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=n.run([b,"--frozen","test","--engine",eng,mode,"--offline"],env,src)
  need(re.findall(r"picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",t)==[("4","4","4","0","0","0")],"incomplete suite")
 smoke=src/"numeric-smoke";n.run([b,"--frozen","build","--emit","exe","--release","--offline","-o",smoke],env,src);elf(smoke)
 need(n.run([smoke],env,src)=="Synthetic unsigned numerical codec only.\n","smoke mismatch")
 so=src/"component.so";hdr=src/"component.h"
 n.run([b,"--frozen","build","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",so],env,src);elf(so,True)
 product_sha=n.sha(so);header_sha=n.sha(hdr);header=hdr.read_text()
 symbols=("glyphbeat_numeric_u28_pack_v1","glyphbeat_numeric_u28_unpack_v1")
 for name in symbols:need(re.search(r"\buint64_t\s+"+name+r"\s*\(\s*uint64_t\s+\w+\s*\)\s*;",header) is not None,"generated ABI missing "+name)
 lib=ctypes.CDLL(str(so),mode=ctypes.RTLD_LOCAL)
 dladdr=ctypes.CDLL(None).dladdr;dladdr.argtypes=[ctypes.c_void_p,ctypes.POINTER(DlInfo)];dladdr.restype=ctypes.c_int
 def loaded_symbol(fn):
  info=DlInfo();need(dladdr(ctypes.cast(fn,ctypes.c_void_p),ctypes.byref(info))!=0 and bool(info.dli_fname),"native symbol identity unavailable")
  p=Path(os.fsdecode(info.dli_fname));need(os.path.samefile(p,so) and n.sha(p)==product_sha,"native loaded module mismatch")
 for name in symbols:
  f=getattr(lib,name);f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint64;loaded_symbol(f)
 for name in ("blood_thread_enter","blood_last_trap_code","blood_cdylib_last_trap"):
  f=getattr(lib,name);f.argtypes=[];f.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 pack,unpack=(getattr(lib,name) for name in symbols);native_calls=0;rows=[]
 need(lib.blood_thread_enter()==0,"thread entry refused")
 def call(f,v,want):
  nonlocal native_calls
  actual=f(n.host_u64(v));n.validate(actual,want,lib.blood_last_trap_code(),lib.blood_cdylib_last_trap());native_calls+=1
  return actual
 try:
  for v in values:
   want=n.expected_bytes(v);token=len(want)*n.BASE+int.from_bytes(want,"big")
   found=call(pack,v,token);decoded=call(unpack,found,v)
   rows.append([decoded,(found%n.BASE).to_bytes(found//n.BASE,"big").hex()])
  for v in (n.MAX+1,n.BASE,n.BAD):call(pack,v,n.BAD)
  for length,payload in n.MALFORMED:call(unpack,length*n.BASE+payload,n.BAD)
  call(unpack,n.BAD,n.BAD)
 finally:lib.blood_thread_leave()
 need(native_calls==1075 and n.digest(rows)==n.EXPECTED and host_rejections==8,"native corpus differs")
 for f in (pack,unpack):loaded_symbol(f)
 need(n.sha(so)==product_sha and n.sha(hdr)==header_sha and n.sha(b)==compiler_sha and n.sha(caller)==caller_sha,"product/compiler/caller changed")
 for name,row in profile["members"].items():
  if not name.startswith("std-store/") or row["type"]!="file":continue
  p=tc/name;need(p.stat().st_size==row["bytes"] and p.stat().st_mtime_ns==int(row["mtime_ns"]) and n.sha(p)==row["sha256"],"store changed")
 for f in files:need(n.sha(src/f)==n.PINS["blood/numeric_u28/"+f],"staged source changed")
 helpers()
 print(json.dumps({"scope":"unchanged detached generic unsigned numerical codec only","new_experiment":True,"existing_glyphbeat_integration":False,"media_encoding_proven":False,"green_linux_arm64_parent":PARENT,"checkout_commit":os.environ.get("GITHUB_SHA"),"compiler":profile["banner"],"compiler_sha256":compiler_sha,"archive":profile["archive_sha256"],"store":profile["store_sha256"],"store_files":profile["store_files"],"store_bytes":profile["store_bytes"],"host":platform.machine(),"actual_native_linux_x64":True,"caller_sha256":caller_sha,"actual_loaded_library_matches":True,"suite_runs":3,"suite_each":4,"valid_values":len(rows),"native_calls":native_calls,"native_semantic_rejections":19,"host_type_rejections":host_rejections,"receipt_negative_controls":4,"both_trap_queries_checked":True,"fixture_sha256":n.digest(rows),"product_sha256":product_sha,"header_sha256":header_sha,"smoke_sha256":n.sha(smoke),"application_source_opened":False,"media_data_read_or_generated":False,"release":False},sort_keys=True))
if __name__=="__main__":main()
