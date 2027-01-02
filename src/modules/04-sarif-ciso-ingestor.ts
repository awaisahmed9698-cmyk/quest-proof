import { readFile } from "node:fs/promises";
import type { QuestProofContext, ProofEvidence } from "../shared-context.js";

interface SarifRun { tool?:{driver?:{name?:unknown,rules?:unknown[]}}; results?:unknown[] }
interface SarifDocument { version?:unknown; runs?:unknown[] }
interface SarifResult { ruleId?:unknown; level?:unknown; properties?:unknown }

function parseJson(text:string):unknown{
  return JSON.parse(text.replace(/^\uFEFF/,""));
}

function ruleIdFrom(value:unknown):string{
  if(typeof value==="object"&&value!==null){
    const o=value as Record<string,unknown>;
    if(typeof o.ruleId==="string")return o.ruleId;
    const rule=o.rule as Record<string,unknown>|undefined;
    if(rule&&typeof rule.id==="string")return rule.id;
  }
  return "";
}

function ingestSarif(text:string,file:string):ProofEvidence[]{
  const parsed=parseJson(text);
  if(typeof parsed!== "object"||parsed===null)throw new Error("SARIF root is not an object");
  const doc=parsed as SarifDocument;
  if(doc.version!=="2.1.0"||!Array.isArray(doc.runs))throw new Error("Expected SARIF v2.1.0 runs");
  const out:ProofEvidence[]=[];
  for(const runUnknown of doc.runs){
    if(typeof runUnknown!== "object"||runUnknown===null)continue;
    const run=runUnknown as SarifRun;
    const toolName=typeof run.tool?.driver?.name==="string"?run.tool.driver.name:"";
    if(!/SAFE-PATCH|EDGE-GUARD/i.test(toolName))continue;
    const results=Array.isArray(run.results)?run.results:[];
    const counts=new Map<string,number>();
    for(const resultUnknown of results){
      if(typeof resultUnknown!== "object"||resultUnknown===null)continue;
      const result=resultUnknown as SarifResult;
      const id=ruleIdFrom(result);
      if(id)counts.set(id,(counts.get(id)??0)+1);
    }
    const rules=Array.isArray(run.tool?.driver?.rules)?run.tool.driver.rules:[];
    const ruleIds=new Set<string>();
    for(const ruleUnknown of rules){
      if(typeof ruleUnknown==="object"&&ruleUnknown!==null){
        const rule=ruleUnknown as Record<string,unknown>;
        if(typeof rule.id==="string")ruleIds.add(rule.id);
      }
    }
    for(const id of new Set([...ruleIds,...counts.keys()])){
      const count=counts.get(id)??0;
      out.push({source:"sarif",ruleId:id,findingCount:count,citation:`${file}#${id}`,detail:`${toolName} SARIF verified ${count} remaining findings for ${id}`});
    }
  }
  return out;
}

function ingestCiso(text:string,file:string):ProofEvidence[]{
  const parsed=parseJson(text);
  if(typeof parsed!== "object"||parsed===null)throw new Error("CISO report root is not an object");
  const o=parsed as Record<string,unknown>;
  const module=typeof o.module==="string"?o.module:"SAFE-PATCH";
  const findings=Array.isArray(o.findings)?o.findings:[];
  const remaining=typeof o.remainingFindings==="number"?o.remainingFindings:findings.length;
  const rules=Array.isArray(o.ruleIds)?o.ruleIds.filter((x):x is string=>typeof x==="string"):[];
  const ids=rules.length?rules:["OWASP-*"];
  return ids.map(ruleId=>({source:"ciso",ruleId,findingCount:remaining,citation:`${file}#${ruleId}`,detail:`${module} CISO report verified ${remaining} remaining findings for ${ruleId}`}));
}

export async function ingestSarifCiso(context: QuestProofContext): Promise<void> {
  context.proofEvidence=[];
  for(const file of context.sarifPaths){
    const text=await readFile(file,"utf8");
    context.proofEvidence.push(...ingestSarif(text,file));
  }
  if(context.cisoPath){
    const text=await readFile(context.cisoPath,"utf8");
    context.proofEvidence.push(...ingestCiso(text,context.cisoPath));
  }
  const wipeFiles=context.tempFiles.filter(x=>x.toLowerCase().includes("wipe"));
  for(const file of wipeFiles){
    const text=await readFile(file,"utf8");
    const match=/SHA256:([a-f0-9]{64})/i.exec(text);
    if(match?.[1])context.proofEvidence.push({source:"wipe",ruleId:"0x00",findingCount:0,citation:`${file}#SHA256:${match[1]}`,detail:"EDGE-GUARD zero-retention wipe receipt"});
  }
}
