import { readdir, readFile } from "node:fs/promises";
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

async function walk(dir:string,root:string,out:RepoEvidence[]):Promise<void>{
  const entries=await readdir(dir,{withFileTypes:true});
  for(const entry of entries){
    if(IGNORED.has(entry.name))continue;
    const full=path.join(dir,entry.name);
    if(entry.isDirectory()) await walk(full,root,out);
    else if(entry.isFile() && entry.name.match(/\.(?:ts|tsx|js|jsx|json|yaml|yml|md|dockerfile)$/i)){
      const text=await readFile(full,"utf8");
      if(entry.name.toLowerCase().endsWith(".json")&&/"schema"\s*:\s*"quest-proof\/trust-packet\/v1"/.test(text))continue;
      const lines=text.split(/\r?\n/);
      for(let i=0;i<lines.length;i++){
        const line=lines[i]??"";
        for(const [pattern,type] of PATTERNS){
          if(pattern.test(line)){
            const relative=path.relative(root,full).replaceAll("\\","/");
            out.push({filePath:relative,lineNumber:i+1,evidenceType:type,detail:line.trim(),citation:`${relative}:${i+1}`});
          }
        }
      }
    }
  }
}

export async function collectRepoEvidence(context: QuestProofContext): Promise<void> {
  context.repoEvidence=[];
  await walk(context.repoPath,context.repoPath,context.repoEvidence);
}
