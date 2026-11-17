from __future__ import annotations

"""Bounded gVisor PoC validation for authorized Daybreak assessments only."""

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib, io, json, os, re, subprocess, tarfile, time
from pathlib import Path
from typing import Any, Mapping, Sequence

from chromatic_security import SecuritySurfaceCompiler
from security_invariants import SecurityInvariantCompiler

MAX_BUNDLE_FILES = 20_000
MAX_BUNDLE_BYTES = 64 * 1024 * 1024
MAX_SINGLE_FILE_BYTES = 4 * 1024 * 1024
DEFAULT_OUTPUT_LIMIT = 256 * 1024
IGNORE_DIRS = {'.git','.hg','.svn','.venv','venv','node_modules','target','dist','build','__pycache__','.pytest_cache','.mypy_cache','.idea','.vscode'}
IGNORE_FILES = {'.env','.env.local','.env.production','id_rsa','id_ed25519'}
SAFE_ENV = {'PYTHONDONTWRITEBYTECODE','PYTHONHASHSEED','PYTEST_DISABLE_PLUGIN_AUTOLOAD','NO_COLOR','CI','LANG','LC_ALL','TZ'}
SECRET_NAME = re.compile(r'(?:secret|token|password|passwd|credential|api[_-]?key|private[_-]?key)', re.I)
IMAGE_RE = re.compile(r'^[A-Za-z0-9._/:+-]+@sha256:[a-f0-9]{64}$')

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()

def _iter_safe_files(root: Path):
    root = root.expanduser().resolve(strict=True)
    count = total = 0
    for current, dirs, names in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        dirs[:] = sorted(d for d in dirs if d not in IGNORE_DIRS and not (current_path/d).is_symlink())
        for name in sorted(names):
            path = current_path/name
            if name in IGNORE_FILES or name.startswith('.env.') or path.is_symlink() or not path.is_file():
                continue
            size = path.stat().st_size
            if size > MAX_SINGLE_FILE_BYTES:
                continue
            count += 1; total += size
            if count > MAX_BUNDLE_FILES or total > MAX_BUNDLE_BYTES:
                raise ValueError('source bundle exceeds Daybreak safety limits')
            yield path, path.relative_to(root).as_posix(), size

def canonical_source_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for path, rel, _ in _iter_safe_files(root):
        digest.update(rel.encode('utf-8','surrogateescape')); digest.update(b'\0')
        with path.open('rb') as handle:
            for chunk in iter(lambda: handle.read(1024*1024), b''):
                digest.update(chunk)
        digest.update(b'\0')
    return digest.hexdigest()

@dataclass(frozen=True, slots=True)
class SandboxPolicy:
    network: str = 'none'
    cpus: float = 1.0
    memory_mb: int = 512
    pids_limit: int = 128
    timeout_seconds: int = 90
    max_output_bytes: int = DEFAULT_OUTPUT_LIMIT
    read_only_root: bool = True
    read_only_source: bool = True
    cap_drop_all: bool = True
    no_new_privileges: bool = True
    user: str = '65532:65532'
    tmpfs_mb: int = 128
    def validate(self):
        if self.network != 'none': raise ValueError('Daybreak PoC jobs are network-disabled by design')
        if not (0.1 <= self.cpus <= 4): raise ValueError('cpus must be 0.1..4')
        if not (64 <= self.memory_mb <= 4096): raise ValueError('memory_mb must be 64..4096')
        if not (16 <= self.pids_limit <= 512): raise ValueError('pids_limit must be 16..512')
        if not (1 <= self.timeout_seconds <= 900): raise ValueError('timeout_seconds must be 1..900')
        if not (4096 <= self.max_output_bytes <= 2*1024*1024): raise ValueError('max_output_bytes out of bounds')
        if not self.read_only_root or not self.read_only_source: raise ValueError('root and source must be read-only')
        if not self.cap_drop_all or not self.no_new_privileges: raise ValueError('least privilege controls are mandatory')
        if self.user.split(':',1)[0] in {'','0','root'}: raise ValueError('PoC containers must not run as root')
        return self

@dataclass(frozen=True, slots=True)
class PoCJob:
    job_id: str
    finding: dict[str,Any]
    source_digest: str
    image: str
    argv: tuple[str,...]
    expected_exit_codes: tuple[int,...] = (0,)
    environment: dict[str,str] = field(default_factory=dict)
    policy: SandboxPolicy = field(default_factory=SandboxPolicy)
    purpose: str = 'authorized local reproduction'
    @property
    def finding_fingerprint(self): return str(self.finding.get('fingerprint') or '')
    def validate(self):
        self.policy.validate()
        if not re.fullmatch(r'[A-Za-z0-9._-]{8,96}',self.job_id): raise ValueError('invalid job_id')
        if not re.fullmatch(r'[a-f0-9]{64}',self.source_digest): raise ValueError('invalid source digest')
        if not IMAGE_RE.fullmatch(self.image): raise ValueError('image must be pinned by immutable sha256 digest')
        if not self.finding_fingerprint: raise ValueError('finding fingerprint is required')
        if not self.argv or len(self.argv)>64: raise ValueError('argv must contain 1..64 items')
        if any(not isinstance(x,str) or not x or len(x)>2048 or '\0' in x for x in self.argv): raise ValueError('invalid argv')
        if not self.expected_exit_codes or any(not isinstance(x,int) or not 0<=x<=255 for x in self.expected_exit_codes): raise ValueError('invalid expected exit code')
        for key,value in self.environment.items():
            if key not in SAFE_ENV or SECRET_NAME.search(key): raise ValueError(f'environment key {key!r} is not allowed')
            if not isinstance(value,str) or len(value)>1024 or '\0' in value: raise ValueError('invalid environment value')
        return self
    def to_dict(self):
        return {'job_id':self.job_id,'finding':dict(self.finding),'finding_fingerprint':self.finding_fingerprint,'source_digest':self.source_digest,'image':self.image,'argv':list(self.argv),'expected_exit_codes':list(self.expected_exit_codes),'environment':dict(self.environment),'policy':asdict(self.policy),'purpose':self.purpose,'surface':SecuritySurfaceCompiler.compile(self.finding,validation_status='planned').to_dict()}
    @classmethod
    def from_dict(cls,payload:Mapping[str,Any]):
        return cls(str(payload.get('job_id','')),dict(payload.get('finding') or {}),str(payload.get('source_digest','')),str(payload.get('image','')),tuple(str(x) for x in payload.get('argv',[])),tuple(int(x) for x in payload.get('expected_exit_codes',[0])),{str(k):str(v) for k,v in dict(payload.get('environment') or {}).items()},SandboxPolicy(**dict(payload.get('policy') or {})),str(payload.get('purpose') or 'authorized local reproduction')).validate()

@dataclass(frozen=True, slots=True)
class ValidationReceipt:
    receipt_version:int; job_id:str; finding_fingerprint:str; source_digest:str; image:str; runtime:str; node_id:str
    started_at:str; finished_at:str; duration_ms:int; outcome:str; exit_code:int|None; timed_out:bool
    expected_exit_codes:tuple[int,...]; stdout_sha256:str; stderr_sha256:str; stdout_excerpt:str; stderr_excerpt:str
    policy:dict[str,Any]; docker_command_digest:str; runtime_version:str
    def to_dict(self):
        payload=asdict(self); payload['expected_exit_codes']=list(self.expected_exit_codes)
        payload['receipt_sha256']=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest(); return payload

def _redact(value:bytes,limit:int):
    digest=hashlib.sha256(value).hexdigest(); text=value[:limit].decode('utf-8','replace')
    text=re.sub(r'-----BEGIN [^-]{0,40}PRIVATE KEY-----[\s\S]*?-----END [^-]{0,40}PRIVATE KEY-----','<redacted-private-key>',text)
    text=re.sub(r'(?<![A-Za-z0-9])[A-Za-z0-9_+/=-]{32,}(?![A-Za-z0-9])','<redacted-token>',text)
    return digest,text

def docker_command(job:PoCJob, source_dir:Path)->list[str]:
    job.validate(); source=source_dir.expanduser().resolve(strict=True)
    if canonical_source_digest(source)!=job.source_digest: raise ValueError('source digest does not match PoC job')
    p=job.policy
    command=['docker','run','--rm','--pull=never','--runtime=runsc','--network=none','--read-only','--cap-drop=ALL','--security-opt=no-new-privileges',f'--pids-limit={p.pids_limit}',f'--memory={p.memory_mb}m',f'--cpus={p.cpus:g}',f'--user={p.user}',f'--tmpfs=/tmp:rw,nosuid,nodev,noexec,size={p.tmpfs_mb}m','--mount',f'type=bind,src={source},dst=/source,readonly','--workdir=/source']
    for key in sorted(job.environment): command += ['--env',f'{key}={job.environment[key]}']
    return command+[job.image,*job.argv]

class LocalGVisorValidator:
    def __init__(self,node_id='local-gvisor'): self.node_id=node_id
    @staticmethod
    def runtime_version():
        try: return subprocess.run(['runsc','--version'],check=False,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=5).stdout.decode('utf-8','replace')[:500].strip()
        except (OSError,subprocess.SubprocessError): return 'unknown'
    def run(self,job:PoCJob,source_dir:Path)->ValidationReceipt:
        command=docker_command(job,source_dir); started_wall=utc_now(); started=time.monotonic(); timed_out=False
        try:
            r=subprocess.run(command,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=job.policy.timeout_seconds,check=False,env={'PATH':os.environ.get('PATH','/usr/bin:/bin')})
            code,stdout,stderr=r.returncode,r.stdout,r.stderr
        except subprocess.TimeoutExpired as exc:
            timed_out=True; code=None; stdout=exc.stdout or b''; stderr=exc.stderr or b''
        duration=int((time.monotonic()-started)*1000); out_hash,out_excerpt=_redact(stdout,job.policy.max_output_bytes); err_hash,err_excerpt=_redact(stderr,job.policy.max_output_bytes)
        outcome='timeout' if timed_out else ('reproduced' if code in job.expected_exit_codes else 'not-reproduced')
        digest=hashlib.sha256('\0'.join(command).encode()).hexdigest()
        return ValidationReceipt(1,job.job_id,job.finding_fingerprint,job.source_digest,job.image,'runsc',self.node_id,started_wall,utc_now(),duration,outcome,code,timed_out,job.expected_exit_codes,out_hash,err_hash,out_excerpt,err_excerpt,asdict(job.policy),digest,self.runtime_version())

def build_bundle(job:PoCJob,source_dir:Path,destination:Path)->Path:
    job.validate(); source=source_dir.expanduser().resolve(strict=True)
    if canonical_source_digest(source)!=job.source_digest: raise ValueError('source digest changed after job creation')
    destination=destination.expanduser().resolve(); destination.parent.mkdir(parents=True,exist_ok=True)
    with tarfile.open(destination,'w:gz',format=tarfile.PAX_FORMAT) as archive:
        raw=(json.dumps(job.to_dict(),sort_keys=True,indent=2)+'\n').encode(); info=tarfile.TarInfo('job.json'); info.size=len(raw); info.mode=0o600; info.mtime=0; archive.addfile(info,io.BytesIO(raw))
        for path,rel,size in _iter_safe_files(source):
            info=tarfile.TarInfo(f'source/{rel}'); info.size=size; info.mode=0o600; info.mtime=0
            with path.open('rb') as handle: archive.addfile(info,handle)
    return destination

def safe_extract_bundle(archive_path:Path,destination:Path):
    destination=destination.resolve(); destination.mkdir(parents=True,exist_ok=True); count=total=0
    with tarfile.open(archive_path,'r:gz') as archive:
        members=archive.getmembers()
        for member in members:
            name=member.name.replace('\\','/')
            if member.issym() or member.islnk() or member.isdev() or member.isfifo() or name.startswith('/') or '..' in Path(name).parts: raise ValueError('unsafe bundle member')
            if member.isfile():
                count+=1; total+=member.size
                if member.size>MAX_SINGLE_FILE_BYTES or count>MAX_BUNDLE_FILES+1 or total>MAX_BUNDLE_BYTES+1024*1024: raise ValueError('bundle exceeds extraction limits')
        archive.extractall(destination,members=members,filter='data')
    job_path=destination/'job.json'; source=destination/'source'
    if not job_path.is_file() or not source.is_dir(): raise ValueError('bundle missing job.json or source')
    job=PoCJob.from_dict(json.loads(job_path.read_text(encoding='utf-8')))
    if canonical_source_digest(source)!=job.source_digest: raise ValueError('extracted source digest mismatch')
    return job,source

def create_job(finding:Mapping[str,Any],source_dir:Path,*,image:str,argv:Sequence[str],expected_exit_codes:Sequence[int]=(0,),policy:SandboxPolicy|None=None,environment:Mapping[str,str]|None=None,purpose='authorized local reproduction')->PoCJob:
    digest=canonical_source_digest(source_dir); fingerprint=str(finding.get('fingerprint') or '')
    seed=json.dumps({'fingerprint':fingerprint,'digest':digest,'image':image,'argv':list(argv)},sort_keys=True,separators=(',',':')).encode()
    return PoCJob('daybreak-'+hashlib.sha256(seed).hexdigest()[:20],dict(finding),digest,image,tuple(argv),tuple(expected_exit_codes),dict(environment or {'PYTHONDONTWRITEBYTECODE':'1','PYTEST_DISABLE_PLUGIN_AUTOLOAD':'1'}),policy or SandboxPolicy(),purpose).validate()

def contract_for_job(job:PoCJob): return SecurityInvariantCompiler.compile(job.to_dict()).to_dict()
