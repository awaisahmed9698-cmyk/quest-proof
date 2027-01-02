import { createHash } from "node:crypto";
import { lstat, readdir, readFile } from "node:fs/promises";
import path from "node:path";
import type { QuestProofContext, RepoEvidence } from "../shared-context.js";

const IGNORED=new Set(["node_modules",".git","dist"]);
const PATTERNS:[RegExp,string][]=[
  [/TLS-HEADER-\*/,"TLS header control"],
  [/process\.env(?:\.|\[)/,"process.env secret usage"],
  [/prepare\s*\(|parameterized|\?\s*,\s*\?/,"parameterized SQL query"],
  [/--network=none/,"Docker no-network flag"],
  [/--read-only/,"Docker read-only flag"],
  [/execFile\s*\(/,"execFile shell-safe execution"],
  [/shell\s*:\s*false/,"shell:false"],
  [/noUncheckedIndexedAccess\s*:\s*true/,"strict TypeScript indexed access"],
  [/\"strict\"\s*:\s*true/,"strict TypeScript"],
  [/MCP-001|tool poisoning/,"MCP tool poisoning control"],
  [/MCP-002|rug-pull/,"MCP schema pinning control"],
  [/MCP-004|taint chain/,"cross-tool taint control"],
  [/MCP-005|supply-chain pin/,"supply-chain pinning control"],
  [/0x00|zero retention|wipe/,"zero-retention wipe control"],
  [/package-lock\.json|npm-shrinkwrap\.json/,"dependency lockfile"],
  [/codeql|security.*workflow|scan.*sarif/,"CI security workflow"]
];

const SHA=/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/i;
const MAX_FILES=2000;
const MAX_FILE_BYTES=512*1024;

async function regularText(file:string):Promise<string|undefined>{
  try{
    const stat=await lstat(file);
    if(!stat.isFile()||stat.isSymbolicLink())return undefined;
    return await readFile(file,"utf8");
  }catch{return undefined;}
}

function validRef(ref:string):boolean{
  if(!ref.startsWith("refs/")||ref.includes("\\")||ref.includes("\0"))return false;
  return ref.split("/").every(part=>part!==""&&part!=="."&&part!==".."&&!/[\x00-\x1f\x7f]/.test(part));
}

async function packedRef(commonDir:string,ref:string):Promise<string|undefined>{
  const text=await regularText(path.join(commonDir,"packed-refs"));
  if(!text)return undefined;
  for(const line of text.split(/\r?\n/)){
    if(!line||line.startsWith("#")||line.startsWith("^"))continue;
    const parts=line.trim().split(/\s+/);
    const sha=parts[0];
    const packed=parts[1];
    if(sha&&packed===ref&&SHA.test(sha))return sha.toLowerCase();
  }
  return undefined;
}

async function resolveRef(commonDir:string,ref:string,depth=0):Promise<string|undefined>{
  if(depth>5||!validRef(ref))return undefined;
  const loose=await regularText(path.join(commonDir,...ref.split("/")));
  const value=loose?.trim();
  if(value&&SHA.test(value))return value.toLowerCase();
  const symbolic=value?.match(/^ref:\s*(refs\/\S+)\s*$/i)?.[1];
  if(symbolic)return resolveRef(commonDir,symbolic,depth+1);
  return packedRef(commonDir,ref);
}

async function resolveGitDir(repoPath:string):Promise<string|undefined>{
  const dotGit=path.join(repoPath,".git");
  const stat=await lstat(dotGit).catch(()=>undefined);
  if(!stat)return undefined;
  if(stat.isDirectory())return dotGit;
  if(!stat.isFile()||stat.isSymbolicLink())return undefined;
  const text=await readFile(dotGit,"utf8").catch(()=>undefined);
  const gitDir=text?.match(/^gitdir:\s*(.+)\s*$/i)?.[1]?.trim();
  if(!gitDir)return undefined;
  const resolved=path.isAbsolute(gitDir)?path.resolve(gitDir):path.resolve(repoPath,gitDir);
  const gitStat=await lstat(resolved).catch(()=>undefined);
  return gitStat?.isDirectory()?resolved:undefined;
}

async function resolveRepoCommitSha(repoPath:string):Promise<string>{
  try{
    const gitDir=await resolveGitDir(repoPath);
    if(!gitDir)return "non-git-snapshot";
    const head=await regularText(path.join(gitDir,"HEAD"));
    if(!head)return "non-git-snapshot";
    const value=head.trim();
    if(SHA.test(value))return value.toLowerCase();
    const ref=value.match(/^ref:\s*(refs\/\S+)\s*$/i)?.[1];
    if(!ref)return "non-git-snapshot";
    const commonText=await regularText(path.join(gitDir,"commondir"));
    const commonDir=commonText?.trim()?path.resolve(gitDir,commonText.trim()):gitDir;
    const commonStat=await lstat(commonDir).catch(()=>undefined);
    if(!commonStat?.isDirectory())return "non-git-snapshot";
    return await resolveRef(commonDir,ref)??"non-git-snapshot";
  }catch{
    return "non-git-snapshot";
  }
}

function redactFallbacks(line:string):string{
  return line
    .replace(/(\|\||\?\?)\s*"([^"\\]*(?:\\.[^"\\]*)*)"/g,"$1 \"[REDACTED]\"")
    .replace(/(\|\||\?\?)\s*'([^'\\]*(?:\\.[^'\\]*)*)'/g,"$1 '[REDACTED]'")
    .replace(/(\|\||\?\?)\s*`([^`\\]*(?:\\.[^`\\]*)*)`/g,"$1 `[REDACTED]`");
}

function updateHash(hash:ReturnType<typeof createHash>,value:string|Buffer):void{
  const bytes=typeof value==="string"?Buffer.from(value,"utf8"):value;
  hash.update(String(bytes.length).padStart(10,"0"));
  hash.update(bytes);
}

async function walk(dir:string,root:string,out:RepoEvidence[],hash:ReturnType<typeof createHash>,state:{fileCount:number},context:QuestProofContext):Promise<void>{
  const entries=await readdir(dir,{withFileTypes:true});
  for(const entry of entries){
    if(IGNORED.has(entry.name))continue;
    const full=path.join(dir,entry.name);
    if(entry.isDirectory()) await walk(full,root,out,hash,state,context);
    else if(entry.isFile() && entry.name.match(/\.(?:ts|tsx|js|jsx|json|yaml|yml|md|dockerfile)$/i)){
      if(state.fileCount>=MAX_FILES)throw new Error(`Repo traversal limit exceeded: ${MAX_FILES} files`);
      state.fileCount++;
      const stat=await lstat(full);
      if(stat.isSymbolicLink())continue;
      if(stat.size>MAX_FILE_BYTES){
        console.error(`Warning: skipped oversized repo file (>512 KiB): ${path.relative(root,full)}`);
        continue;
      }
      const bytes=await readFile(full);
      context.sensitiveBuffers.push(bytes);
      const relative=path.relative(root,full).replaceAll("\\","/");
      updateHash(hash,relative);
      updateHash(hash,bytes);
      const text=bytes.toString("utf8");
      if(entry.name.toLowerCase().endsWith(".json")&&/"schema"\s*:\s*"quest-proof\/trust-packet\/v1"/.test(text))continue;
      const lines=text.split(/\r?\n/);
      for(let i=0;i<lines.length;i++){
        const line=lines[i]??"";
        for(const [pattern,type] of PATTERNS){
          if(pattern.test(line)){
            out.push({filePath:relative,lineNumber:i+1,evidenceType:type,detail:redactFallbacks(line.trim()),citation:`${relative}:${i+1}`});
          }
        }
      }
    }
  }
}

export async function collectRepoEvidence(context: QuestProofContext): Promise<void> {
  context.repoEvidence=[];
  context.repoCommitSha=await resolveRepoCommitSha(context.repoPath);
  const hash=createHash("sha256");
  await walk(context.repoPath,context.repoPath,context.repoEvidence,hash,{fileCount:0},context);
  context.scannedTreeSha256=hash.digest("hex");
}
