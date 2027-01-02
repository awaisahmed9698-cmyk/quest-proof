#!/usr/bin/env node
import { createInterface } from "node:readline";
import { createContext } from "../shared-context.js";
import { parseQuestionnaire } from "./02-questionnaire-parser.js";
import { collectRepoEvidence } from "./03-repo-evidence-collector.js";
import { ingestSarifCiso } from "./04-sarif-ciso-ingestor.js";
import { matchEvidence } from "./05-evidence-matcher-byok.js";
import { bridgeGaps } from "./06-gap-remediation-bridge.js";
import { exportTrustPacket } from "./07-trust-packet-exporter.js";
import { wipeZeroRetention } from "./08-zero-retention-wiper.js";

interface JsonRpcRequest { jsonrpc?:unknown; id?:unknown; method?:unknown; params?:unknown }
interface JsonRpcResponse { jsonrpc:"2.0"; id:unknown; result?:unknown; error?:{code:number;message:string} }

function argsMap(argv:string[]):Map<string,string|boolean>{
  const out=new Map<string,string|boolean>();
  for(let i=0;i<argv.length;i++){
    const x=argv[i]??"";
    if(x.startsWith("--")){
      const key=x.slice(2);
      const next=argv[i+1];
      if(next&&!next.startsWith("--")){out.set(key,next);i++;}else out.set(key,true);
    }
  }
  return out;
}
function stringArg(map:Map<string,string|boolean>,key:string):string|undefined{const v=map.get(key);return typeof v==="string"?v:undefined;}
function formatArg(v:string|undefined):"csv"|"markdown"|"json"{return v==="csv"||v==="markdown"||v==="json"?v:"json";}
function booleanArg(map:Map<string,string|boolean>,key:string):boolean{return map.get(key)===true;}

async function runFill(argv:string[]):Promise<void>{
  const map=argsMap(argv);
  const repo=stringArg(map,"repo")??".";
  const questionnaire=stringArg(map,"questionnaire");
  const ciso=stringArg(map,"ciso");
  const out=stringArg(map,"out");
  const brandName=stringArg(map,"brand-name");
  const brandLogo=stringArg(map,"brand-logo");
  const context=createContext({
    repoPath:repo,
    ...(questionnaire ? { questionnairePath: questionnaire } : {}),
    sarifPaths:(stringArg(map,"sarif")??"").split(",").filter(Boolean),
    ...(ciso ? { cisoPath: ciso } : {}),
    format:formatArg(stringArg(map,"format")),
    ...(out ? { outPath: out } : {}),
    ...(brandName ? { brandName } : {}),
    ...(brandLogo ? { brandLogo } : {}),
    demo:map.get("demo")===true,
    certificate:booleanArg(map,"certificate")
  });
  await parseQuestionnaire(context);
  await collectRepoEvidence(context);
  await ingestSarifCiso(context);
  await matchEvidence(context);
  await bridgeGaps(context);
  await exportTrustPacket(context);
  process.stdout.write(context.output+"\n");
  await wipeZeroRetention(context,false);
}

async function handleRpc(req:JsonRpcRequest):Promise<JsonRpcResponse>{
  const id=req.id??null;
  if(req.jsonrpc!=="2.0")return {jsonrpc:"2.0",id,error:{code:-32600,message:"Invalid Request"}};
  if(req.method==="initialize")return {jsonrpc:"2.0",id,result:{protocolVersion:"2024-11-05",capabilities:{tools:{}},serverInfo:{name:"quest-proof",version:"0.1.4"}}};
  if(req.method==="tools/list")return {jsonrpc:"2.0",id,result:{tools:[{name:"quest_proof_fill",description:"Deterministic local questionnaire fill",inputSchema:{type:"object",properties:{repo:{type:"string"},questionnaire:{type:"string"},sarif:{type:"array",items:{type:"string"}},ciso:{type:"string"},format:{type:"string",enum:["csv","markdown","json"]},demo:{type:"boolean"},brandName:{type:"string"},brandLogo:{type:"string"},certificate:{type:"boolean"}},required:["repo"]}}]}};
  if(req.method==="tools/call"){
    const params=typeof req.params==="object"&&req.params!==null?req.params as Record<string,unknown>:{};
    const name=params.name;
    if(name!=="quest_proof_fill")return {jsonrpc:"2.0",id,error:{code:-32602,message:"Unknown tool"}};
    const args=typeof params.arguments==="object"&&params.arguments!==null?params.arguments as Record<string,unknown>:{};
    const repo=typeof args.repo==="string"?args.repo:".";
    const sarif=Array.isArray(args.sarif)?args.sarif.filter((x):x is string=>typeof x==="string"):[];
    const questionnaire=typeof args.questionnaire==="string"?args.questionnaire:undefined;
    const ciso=typeof args.ciso==="string"?args.ciso:undefined;
    const brandName=typeof args.brandName==="string"?args.brandName:undefined;
    const brandLogo=typeof args.brandLogo==="string"?args.brandLogo:undefined;
    if(brandLogo!==undefined&&!/^https:\/\/\S+/i.test(brandLogo))return {jsonrpc:"2.0",id,error:{code:-32602,message:"brandLogo must be an https:// URL in MCP mode"}};
    const context=createContext({repoPath:repo,...(questionnaire?{questionnairePath:questionnaire}:{}),sarifPaths:sarif,...(ciso?{cisoPath:ciso}:{}),format:formatArg(typeof args.format==="string"?args.format:undefined),demo:args.demo===true,...(brandName?{brandName}:{}),...(brandLogo?{brandLogo}:{}),certificate:args.certificate===true});
    await parseQuestionnaire(context);await collectRepoEvidence(context);await ingestSarifCiso(context);await matchEvidence(context);await bridgeGaps(context);await exportTrustPacket(context);
    const result={content:[{type:"text",text:context.output}],isError:false};
    await wipeZeroRetention(context,false);
    return {jsonrpc:"2.0",id,result};
  }
  return {jsonrpc:"2.0",id,error:{code:-32601,message:"Method not found"}};
}

async function runMcp():Promise<void>{
  const rl=createInterface({input:process.stdin,crlfDelay:Infinity});
  for await(const line of rl){
    if(!line.trim())continue;
    try{
      const parsed:unknown=JSON.parse(line);
      if(typeof parsed!== "object"||parsed===null)throw new Error("Request not object");
      const response=await handleRpc(parsed as JsonRpcRequest);
      process.stdout.write(JSON.stringify(response)+"\n");
    }catch(error){
      const message=error instanceof Error?error.message:"Invalid JSON";
      process.stdout.write(JSON.stringify({jsonrpc:"2.0",id:null,error:{code:-32700,message}})+"\n");
    }
  }
}

async function main():Promise<void>{
  const argv=process.argv.slice(2);
  if(argv.includes("--mcp"))await runMcp();
  else if(argv[0]==="fill")await runFill(argv.slice(1));
  else{
    process.stdout.write("Usage: quest-proof fill --repo <dir> [options]\\n       quest-proof --mcp\\n");
    process.exitCode=1;
  }
}
main().catch(error=>{process.stderr.write(`${error instanceof Error?error.message:String(error)}\n`);process.exitCode=1;});
