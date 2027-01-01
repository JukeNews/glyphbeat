"""Native Windows x64 validation of unchanged detached generic numerical codec."""
import ctypes,json,os,re,shutil,sys
from pathlib import Path
from ctypes import wintypes
from stage030 import stage,sha,need,run
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[2]
PARENT="337031f97942568a266e76550bfe7fc47d044ae4"
PINS={
 "blood/numeric_u28/windows030/census_blood030_windows.py": "1f75f9dc8a6b1c34f81da356ae96b5483f7158a42275c1d6753bd4cf32ddf971",
 "blood/numeric_u28/windows030/full-census.json": "2590a0effa88feff6625a0fe128ef76fc9e83fe338c4de91a28a262a47e0c634",
 "blood/numeric_u28/windows030/pe_probe.py": "d7be789fff9b3d47cc5b3a2ec03e93c7d070e69f0137e1fa888ee918247dd953",
 "blood/numeric_u28/windows030/stage030.py": "1581123bd8979431bf09cb4ed2fde2509e44b07f7ee3064360d49a3b06aeceb1",
 "blood/numeric_u28/windows030/win_observe.py": "6fae5cfa6be645d4a861e4e8e0f5facfab04aa3e162d0222633b0d3d3ce28bbc",
 "blood/numeric_u28/windows030/windows_sdk.py": "ca3a1edcf28a1f7d9845401f50cb64f3382133011f0d47da2735c4042e928db6",
 "blood/numeric_u28/run.py": "b93a4abeb96ea3182c667e131a5126c84a579335c7161712471b05a659e4d105"
}
def check_pins():
 for n,h in PINS.items():
  p=ROOT/n;need(p.is_file() and not p.is_symlink() and sha(p)==h,"source SHA differs: "+n)
def helpers():
 check_pins()
 sys.path.insert(0,str(HERE.parent))
 import run as numeric
 import windows_sdk,pe_probe,win_observe
 numeric.check_pins()
 return numeric,windows_sdk,pe_probe,win_observe
def worker(src):
 numeric,sdk,pe,_=helpers();host=sdk.native_x64()
 raw=src/"component.dll";need(raw.is_file() and not raw.is_symlink(),"invalid DLL");p=raw.resolve(strict=True)
 before=pe.inspect(p);abi=pe.inprocess_pair(host["host_machine"],host["process_machine"],host["caller"],before)
 need(abi["route"]=="windows-x64-native-host","native DLL route required")
 lib=ctypes.CDLL(str(p),winmode=0x100|0x800)
 k=ctypes.WinDLL("kernel32.dll",use_last_error=True);fn=k.GetModuleFileNameW
 fn.argtypes=[wintypes.HMODULE,wintypes.LPWSTR,wintypes.DWORD];fn.restype=wintypes.DWORD
 buf=ctypes.create_unicode_buffer(32768);n=fn(lib._handle,buf,len(buf))
 need(0<n<len(buf)-1 and os.path.samefile(buf.value,p) and sha(Path(buf.value))==before["sha256"],"DLL identity mismatch")
 symbols=("glyphbeat_numeric_u28_pack_v1","glyphbeat_numeric_u28_unpack_v1")
 for name in symbols:
  f=getattr(lib,name);f.argtypes=[ctypes.c_uint64];f.restype=ctypes.c_uint64
 for name in ("blood_thread_enter","blood_last_trap_code","blood_cdylib_last_trap"):
  f=getattr(lib,name);f.argtypes=[];f.restype=ctypes.c_int32
 lib.blood_thread_leave.argtypes=[];lib.blood_thread_leave.restype=None
 for n in ("package.blood","main.blood","codec.blood","tests.blood"):
  need(sha(src/n)==numeric.PINS["blood/numeric_u28/"+n],"staged source differs")
 values=numeric.fixture();expected=[[n,numeric.expected_bytes(n).hex()] for n in values]
 need(numeric.digest(expected)==numeric.EXPECTED,"oracle fixture identity")
 for args in [(1,0,0,0),(False,0,0,0),(0,0,1,0),(0,0,0,1)]:
  try:numeric.validate(*args)
  except RuntimeError:pass
  else:raise RuntimeError("bad native receipt accepted")
 host_rejections=0
 for n in [-1,1<<64,True,False,1.0,None,"1",b"1"]:
  try:numeric.host_u64(n)
  except ValueError:host_rejections+=1
  else:raise RuntimeError("non-u64 accepted")
 pack,unpack=(getattr(lib,n) for n in symbols);native_calls=0;rows=[]
 need(lib.blood_thread_enter()==0,"thread entry refused")
 def call(f,n,want):
  nonlocal native_calls
  actual=f(numeric.host_u64(n));numeric.validate(actual,want,lib.blood_last_trap_code(),lib.blood_cdylib_last_trap());native_calls+=1
  return actual
 try:
  for n in values:
   want=numeric.expected_bytes(n);token=len(want)*numeric.BASE+int.from_bytes(want,"big")
   found=call(pack,n,token);decoded=call(unpack,found,n);count=found//numeric.BASE;payload=found%numeric.BASE
   rows.append([decoded,payload.to_bytes(count,"big").hex()])
  for n in (numeric.MAX+1,numeric.BASE,numeric.BAD):call(pack,n,numeric.BAD)
  for length,payload in numeric.MALFORMED:call(unpack,length*numeric.BASE+payload,numeric.BAD)
  call(unpack,numeric.BAD,numeric.BAD)
 finally:lib.blood_thread_leave()
 need(native_calls==1075 and numeric.digest(rows)==numeric.EXPECTED and host_rejections==8,"native corpus differs")
 need(sha(p)==before["sha256"],"DLL changed")
 for n in ("package.blood","main.blood","codec.blood","tests.blood"):
  need(sha(src/n)==numeric.PINS["blood/numeric_u28/"+n],"staged source differs")
 numeric.check_pins();check_pins()
 print(json.dumps({"native_calls":native_calls,"valid_values":len(rows),"native_semantic_rejections":19,"host_type_rejections":host_rejections,"receipt_negative_controls":4,"fixture_sha256":numeric.digest(rows),"both_trap_queries_checked":True,"actual_loaded_dll_matches":True,"actual_caller_dll_abi":abi["route"],"caller_sha256":abi["caller_sha256"],"dll_sha256":abi["dll_sha256"]},sort_keys=True))
def main():
 numeric,sdk,pe,obs=helpers();host=sdk.native_x64()
 archive,tc,scratch=map(lambda p:Path(p).resolve(),sys.argv[1:4])
 need(scratch.is_dir() and not scratch.is_relative_to(ROOT),"scratch overlaps checkout")
 pin=json.loads((HERE/"full-census.json").read_text());stage(archive,tc,pin)
 for n in pin["profile"]["exe"]:
  sign=scratch/"verify-signature.ps1";sign.write_text("param([string]$p) $s=Get-AuthenticodeSignature -LiteralPath $p; if ($s.Status -ne 'Valid' -or !$s.TimeStamperCertificate -or $s.SignerCertificate.Subject -notmatch 'Anomaly Innovations') { exit 1 }; Write-Output 'Official signed compiler trust PASS'",encoding="utf-8")
  run(["pwsh","-NoProfile","-File",sign,tc/n],os.environ.copy(),scratch)
 src=scratch/"source";src.mkdir();files=("package.blood","main.blood","codec.blood","tests.blood")
 for n in files:shutil.copyfile(HERE.parent/n,src/n)
 env=sdk.isolated_sdk_env(os.environ);need(env.get("VSCMD_ARG_TGT_ARCH","").lower()=="x64","actual x64 SDK required")
 for n in ("home","tmp","cache","app"):(scratch/n).mkdir()
 env.update(HOME=str(scratch/"home"),USERPROFILE=str(scratch/"home"),LOCALAPPDATA=str(scratch/"app"),APPDATA=str(scratch/"app"),TEMP=str(scratch/"tmp"),TMP=str(scratch/"tmp"),TMPDIR=str(scratch/"tmp"),BLOOD_PKG_CACHE=str(scratch/"cache"),BLOOD_TOOLCHAIN="local",BLOOD_STD_STORE=str(tc/"share/blood/std-store"),BLOOD_CC=os.environ["BLOOD_CC"],BLOOD_OFFLINE="1",BLOOD_NO_VERDICT_CACHE="1",SOURCE_DATE_EPOCH="0")
 b=tc/"bin/blood.exe";compiler_sha=sha(b)
 def observed(exe,args,timeout=30):
  proof,out,err=obs.run_observed(exe,args,src,env,0x8664,0x8664,timeout=timeout)
  need(proof["rc"]==0 and proof["actual_image_matches"] is True and proof["process_executed"] is True and proof["architecture"]["route"]=="windows-x64-native-host" and proof["image"]["sha256"]==sha(exe) and not err,"unverified native child process")
  return proof,out
 proof,out=observed(b,["--version"]);need(out.decode("utf8","strict").strip()==pin["expected_upstream_banner"],"compiler banner")
 for args in (["check","--offline"],["--frozen","check","--offline"]):
  need(run([b,*args],env,src).strip()=="ok: check","check differs")
 for engine,mode in (("vm","--dev"),("native","--dev"),("native","--release")):
  t=run([b,"--frozen","test","--engine",engine,mode,"--offline"],env,src)
  need(re.findall(r"picked=(\d+) executed=(\d+) passed=(\d+) failed=(\d+) skipped=(\d+) refused=(\d+)",t)==[("4","4","4","0","0","0")],"incomplete suite")
 smoke=src/"numeric-smoke.exe";run([b,"--frozen","build","--target","windows-x64","--emit","exe","--release","--offline","-o",smoke],env,src)
 p,out=observed(smoke,[]);need(out.replace(b"\r\n",b"\n")==b"Synthetic unsigned numerical codec only.\n","smoke differs")
 dll=src/"component.dll";hdr=src/"component.h"
 run([b,"--frozen","build","--target","windows-x64","--emit","cdylib","--emit-header",hdr,"--release","--offline","-o",dll],env,src)
 product_sha=sha(dll);header_sha=sha(hdr);header=hdr.read_text(encoding="utf-8")
 for name in ("glyphbeat_numeric_u28_pack_v1","glyphbeat_numeric_u28_unpack_v1"):
  need(re.search(r"\buint64_t\s+"+name+r"\s*\(\s*uint64_t\s+\w+\s*\)\s*;",header) is not None,"generated ABI missing "+name)
 py=Path(sys.executable);proof,out=observed(py,["-B",Path(__file__).resolve(),"--worker",src],timeout=300)
 result=json.loads(out)
 counts={"native_calls":1075,"valid_values":528,"native_semantic_rejections":19,"host_type_rejections":8,"receipt_negative_controls":4}
 need(all(type(result.get(k)) is int and result[k]==v for k,v in counts.items()),"native receipt census")
 need(result.get("fixture_sha256")==numeric.EXPECTED and result.get("both_trap_queries_checked") is True and result.get("actual_loaded_dll_matches") is True and result.get("actual_caller_dll_abi")=="windows-x64-native-host" and result.get("caller_sha256")==proof["image"]["sha256"] and result.get("dll_sha256")==product_sha,"native receipt identity")
 need(sha(dll)==product_sha and sha(hdr)==header_sha and sha(b)==compiler_sha,"binary changed")
 for path,n,h,t in pin["store_rows"]:
  p=tc/"share/blood/std-store"/path;need(p.stat().st_size==n and sha(p)==h and (t is None or p.stat().st_mtime_ns==int(t)),"store changed")
 for n in files:need(sha(src/n)==numeric.PINS["blood/numeric_u28/"+n],"staged source changed")
 numeric.check_pins();check_pins()
 print(json.dumps({"scope":"unchanged new detached generic unsigned numerical codec only","new_experiment":True,"existing_glyphbeat_integration":False,"media_encoding_proven":False,"green_macos_parent":PARENT,"checkout_commit":os.environ.get("GITHUB_SHA"),"compiler":pin["expected_upstream_banner"],"compiler_sha256":compiler_sha,"archive":pin["profile"]["archive_sha256"],"store":pin["store"],"actual_native_windows_x64":True,"suite_runs":3,"suite_each":4,"native":result,"product_sha256":product_sha,"header_sha256":header_sha,"smoke_sha256":sha(smoke),"application_source_opened":False,"media_data_read_or_generated":False,"release":False},sort_keys=True))
if __name__=="__main__":
 if len(sys.argv)==3 and sys.argv[1]=="--worker":worker(Path(sys.argv[2]).resolve())
 else:main()
