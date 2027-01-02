import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import test from "node:test";
import { createContext } from "../src/shared-context.js";
import { BUILTIN_QUESTIONS, parseQuestionnaire } from "../src/modules/02-questionnaire-parser.js";
import { collectRepoEvidence } from "../src/modules/03-repo-evidence-collector.js";
import { ingestSarifCiso } from "../src/modules/04-sarif-ciso-ingestor.js";
import { matchEvidence } from "../src/modules/05-evidence-matcher-byok.js";
import { bridgeGaps } from "../src/modules/06-gap-remediation-bridge.js";
import { exportTrustPacket } from "../src/modules/07-trust-packet-exporter.js";
import { wipeZeroRetention } from "../src/modules/08-zero-retention-wiper.js";

test("all 8 modules and built-in 15-question questionnaire",async()=>{
  assert.equal(BUILTIN_QUESTIONS.length,15);
  const c=createContext({demo:true});
  await parseQuestionnaire(c);assert.equal(c.questions.length,15);
});

test("CSV RFC-4180 quoted fields and JSON/Markdown parsing",async()=>{
  const dir=await mkdtemp(path.join(tmpdir(),"qp-"));
  const csv=path.join(dir,"q.csv");await writeFile(csv,'id,category,question,keywords,required_rule_ids\nQ1,"Cat","Does ""this"" work?",tls|encrypt,TLS-HEADER-*');
  const c=createContext({questionnairePath:csv});
  await parseQuestionnaire(c);assert.equal(c.questions[0]?.question,'Does "this" work?');
  const json=path.join(dir,"q.json");await writeFile(json,'[{"id":"J","question":"JSON?","keywords":["x"],"requiredRuleIds":[]}]');
  const cj=createContext({questionnairePath:json});await parseQuestionnaire(cj);assert.equal(cj.questions[0]?.id,"J");
  const md=path.join(dir,"q.md");await writeFile(md,"- Is markdown parsed?\n");
  const cm=createContext({questionnairePath:md});await parseQuestionnaire(cm);assert.equal(cm.questions[0]?.id,"MD-001");
  await rm(dir,{recursive:true,force:true});
});

test("repo evidence exact citations and no-hallucination gate",async()=>{
  const dir=await mkdtemp(path.join(tmpdir(),"qp-"));
  await writeFile(path.join(dir,"evidence.ts"),"const untouched = true;\nprocess.env.SECRET\nprepare('SELECT ?')\nexecFile('x',{shell:false})\n");
  await writeFile(path.join(dir,"trust1.json"),'{"schema":"quest-proof/trust-packet/v1","questions":[{"explanation":"process.env missing evidence"}]}');
  const c=createContext({repoPath:dir,demo:true});await parseQuestionnaire(c);await collectRepoEvidence(c);
  assert.ok(c.repoEvidence.some(e=>e.citation==="evidence.ts:2"));
  assert.ok(!c.repoEvidence.some(e=>e.citation.startsWith("trust1.json")));
  c.questions=[{id:"X",category:"Test",question:"Test?",keywords:["process.env"],requiredRuleIds:["NOPE"]}];
  await matchEvidence(c);assert.equal(c.filled[0]?.answer,"Yes");
  c.questions=[{id:"Y",category:"Test",question:"Missing?",keywords:["absent"],requiredRuleIds:["NOPE"]}];
  await matchEvidence(c);assert.equal(c.filled[0]?.answer,"GAP_DETECTED");
  assert.match(c.scannedTreeSha256,/^[a-f0-9]{64}$/);
  assert.ok(c.sensitiveBuffers.length>0);
  const raw=c.sensitiveBuffers[0];
  await wipeZeroRetention(c,false);
  assert.ok(raw?.every(x=>x===0));
  await rm(dir,{recursive:true,force:true});
});

test("documentation evidence cannot satisfy code controls",async()=>{
  const dir=await mkdtemp(path.join(tmpdir(),"qp-docs-"));
  await writeFile(path.join(dir,"security.md"),"process.env.SECRET");
  const c=createContext({repoPath:dir,demo:true});await parseQuestionnaire(c);
  c.questions=[{id:"DOC",category:"Test",question:"Secrets?",keywords:["process.env"],requiredRuleIds:["NOPE"]}];
  await collectRepoEvidence(c);await matchEvidence(c);
  assert.equal(c.filled[0]?.answer,"GAP_DETECTED");
  await rm(dir,{recursive:true,force:true});
});

test("Git HEAD commit extraction and non-git fallback",async()=>{
  const dir=await mkdtemp(path.join(tmpdir(),"qp-git-"));
  const gitDir=path.join(dir,".git");
  await mkdir(path.join(gitDir,"refs","heads"),{recursive:true});
  const sha="a".repeat(40);
  await writeFile(path.join(gitDir,"HEAD"),"ref: refs/heads/main\n");
  await writeFile(path.join(gitDir,"refs","heads","main"),`${sha}\n`);
  const git=createContext({repoPath:dir});await collectRepoEvidence(git);assert.equal(git.repoCommitSha,sha);
  const packedDir=await mkdtemp(path.join(tmpdir(),"qp-packed-"));
  const packedGit=path.join(packedDir,".git");
  await mkdir(packedGit,{recursive:true});
  await writeFile(path.join(packedGit,"HEAD"),"ref: refs/heads/main\n");
  await writeFile(path.join(packedGit,"packed-refs"),`# pack-refs with: peeled fully-peeled sorted\n${sha} refs/heads/main\n`);
  const packed=createContext({repoPath:packedDir});await collectRepoEvidence(packed);assert.equal(packed.repoCommitSha,sha);
  const nonGit=await mkdtemp(path.join(tmpdir(),"qp-nongit-"));
  const fallback=createContext({repoPath:nonGit});await collectRepoEvidence(fallback);assert.equal(fallback.repoCommitSha,"non-git-snapshot");
  await rm(dir,{recursive:true,force:true});await rm(packedDir,{recursive:true,force:true});await rm(nonGit,{recursive:true,force:true});
});

test("SAFE-PATCH and EDGE-GUARD SARIF ingestion plus CISO",async()=>{
  const dir=await mkdtemp(path.join(tmpdir(),"qp-"));
  const safe=path.join(dir,"safe.sarif");await writeFile(safe,"\uFEFF"+JSON.stringify({version:"2.1.0",runs:[{tool:{driver:{name:"SAFE-PATCH",rules:[{id:"OWASP-A03"}]}},results:[]}]}));
  const edge=path.join(dir,"edge.sarif");await writeFile(edge,JSON.stringify({version:"2.1.0",runs:[{tool:{driver:{name:"EDGE-GUARD",rules:[{id:"MCP-001"}]}},results:[]}]}));
  const ciso=path.join(dir,"ciso.json");await writeFile(ciso,JSON.stringify({module:"SAFE-PATCH",remainingFindings:0,ruleIds:["MCP-005"]}));
  const c=createContext({sarifPaths:[safe,edge],cisoPath:ciso});
  await ingestSarifCiso(c);assert.equal(c.proofEvidence.length,3);assert.ok(c.proofEvidence.every(e=>e.findingCount===0));
  await rm(dir,{recursive:true,force:true});
});

test("gap remediation, exporter manifest, and 0x00 wipe",async()=>{
  const c=createContext({format:"json",demo:false,repoCommitSha:"a".repeat(40),scannedTreeSha256:"b".repeat(64)});
  await parseQuestionnaire(c);c.questions=c.questions.slice(0,1);c.filled=[{id:"X",category:"X",question:"X?",answer:"GAP_DETECTED",explanation:"missing",citations:[],remediation:[]}];
  await bridgeGaps(c);assert.equal(c.filled[0]?.remediation.length,2);
  assert.deepEqual(c.filled[0]?.remediation,[
    "npx safe-patch@0.3.2 scan .",
    "npx --yes @awaisahmed9698/edge-guard@0.1.5 scan <url> --format sarif --out edge-guard.sarif"
  ]);
  await exportTrustPacket(c);assert.match(c.manifestHash,/^[a-f0-9]{64}$/);assert.match(c.output,/GAP_DETECTED/);
  assert.match(c.trustPacketOutput,/\"repoCommitSha\": \"a{40}\"/);
  assert.match(c.trustPacketOutput,/\"scannedTreeSha256\": \"b{64}\"/);
  const parsed=JSON.parse(c.trustPacketOutput) as Record<string,unknown>;
  const manifest=parsed.manifestHash;
  delete parsed.manifestHash;
  const canonicalize=(value:unknown):unknown=>{
    if(Array.isArray(value))return value.map(canonicalize);
    if(typeof value==="object"&&value!==null){
      const out:Record<string,unknown>={};
      for(const key of Object.keys(value).sort())out[key]=canonicalize((value as Record<string,unknown>)[key]);
      return out;
    }
    return value;
  };
  const recomputed=createHash("sha256").update(JSON.stringify(canonicalize(parsed))).digest("hex");
  assert.equal(manifest,`SHA256:${recomputed}`);
  assert.notEqual(parsed.generatedAt,"2027-01-01T00:00:00.000Z");
  const buffer=new Uint8Array([1,2,3]);
  const temp=path.join(tmpdir(),`qp-wipe-${Date.now()}.tmp`);
  await writeFile(temp,"secret");
  c.sensitiveBuffers=[buffer];c.tempFiles=[temp];
  await wipeZeroRetention(c);assert.deepEqual([...c.sensitiveBuffers],[]);assert.match(c.wipeReceipt,/^SHA256:[a-f0-9]{64}$/);
  assert.deepEqual([...buffer],[0,0,0]);
  await assert.rejects(readFile(temp),{code:"ENOENT"});assert.match(c.wipeReceipt,/^SHA256:[a-f0-9]{64}$/);
});

test("white-label certificate generation",async()=>{
  const c=createContext({format:"json",brandName:"Northstar Security",brandLogo:"https://example.test/logo.png",certificate:true,demo:false,repoCommitSha:"b".repeat(40)});
  await parseQuestionnaire(c);c.questions=c.questions.slice(0,1);
  c.filled=[{id:"X",category:"X",question:"X?",answer:"GAP_DETECTED",explanation:"missing",citations:[],remediation:[]}];
  await exportTrustPacket(c);
  assert.match(c.output,/Northstar Security/);
  assert.match(c.output,/GAPS DETECTED — Action Required \(1 Unverified Controls\)/);
  assert.ok(!c.output.includes("0 Exposed Passwords/API Keys Confirmed"));
  assert.ok(!c.output.includes("OWASP &amp; MCP Controls Verified"));
  assert.match(c.output,/SHA256:[a-f0-9]{64}/);
  assert.match(c.wipeReceipt,/^SHA256:[a-f0-9]{64}$/);
  assert.match(c.output,/https:\/\/example\.test\/logo\.png/);
  assert.match(c.output,/Verified via ZeroTrust Automated Audit/);
  assert.match(c.output,/HEAD Commit SHA: b{40}/);
  const md=createContext({format:"markdown",brandName:"Northstar",certificate:true,repoCommitSha:"c".repeat(40)});
  await parseQuestionnaire(md);md.questions=md.questions.slice(0,1);md.filled=[{id:"X",category:"X",question:"X?",answer:"GAP_DETECTED",explanation:"missing",citations:[],remediation:[]}];
  await exportTrustPacket(md);assert.match(md.output,/# Northstar — Security & Zero-Exposure Certificate/);assert.match(md.output,/Verified via ZeroTrust Automated Audit/);assert.match(md.output,/HEAD Commit SHA: c{40}/);assert.match(md.trustPacketOutput,/HEAD Commit SHA: c{40}/);
});

test("HTTP and invalid local logo URLs are rejected",async()=>{
  const http=createContext({format:"json",brandLogo:"http://example.test/logo.png",certificate:true,demo:false});
  http.filled=[{id:"X",category:"X",question:"X?",answer:"GAP_DETECTED",explanation:"missing",citations:[],remediation:[]}];
  await assert.rejects(exportTrustPacket(http),/HTTP URLs are insecure/);
  const dir=await mkdtemp(path.join(tmpdir(),"qp-logo-bad-"));
  const bad=path.join(dir,"bad.png");await writeFile(bad,"not-an-image");
  const invalid=createContext({format:"json",brandLogo:bad,certificate:true,demo:false});
  invalid.filled=[{id:"X",category:"X",question:"X?",answer:"GAP_DETECTED",explanation:"missing",citations:[],remediation:[]}];
  await assert.rejects(exportTrustPacket(invalid),/valid PNG, JPEG, GIF, or WEBP/);
  await rm(dir,{recursive:true,force:true});
});

test("adversarial branding is escaped and unsafe logo URI is ignored",async()=>{
  const c=createContext({format:"json",brandName:"<script>evil()</script> Acme",brandLogo:"javascript:alert(1)",certificate:true,demo:false});
  await parseQuestionnaire(c);c.questions=c.questions.slice(0,1);
  c.filled=[{id:"X",category:"X",question:"X?",answer:"GAP_DETECTED",explanation:"missing",citations:[],remediation:[]}];
  await exportTrustPacket(c);
  assert.match(c.output,/&lt;script&gt;evil\(\)&lt;\/script&gt; Acme/);
  assert.ok(!c.output.includes("<script>evil()</script>"));
  assert.ok(!c.output.includes("javascript:alert(1)"));
  assert.match(c.output,/class="monogram"/);
});

test("brand-logo symlink is rejected",async()=>{
  const dir=await mkdtemp(path.join(tmpdir(),"qp-logo-"));
  const link=path.join(dir,"logo.png");
  await symlink(dir,link,"junction");
  const c=createContext({format:"json",brandLogo:link,certificate:true,demo:false});
  await parseQuestionnaire(c);c.questions=c.questions.slice(0,1);
  c.filled=[{id:"X",category:"X",question:"X?",answer:"GAP_DETECTED",explanation:"missing",citations:[],remediation:[]}];
  await assert.rejects(exportTrustPacket(c),/regular non-symlink file/);
  await rm(dir,{recursive:true,force:true});
});

test("cross-module import isolation",async()=>{
  const files=["02-questionnaire-parser.ts","03-repo-evidence-collector.ts","04-sarif-ciso-ingestor.ts","05-evidence-matcher-byok.ts","06-gap-remediation-bridge.ts","07-trust-packet-exporter.ts","08-zero-retention-wiper.ts"];
  const modules=await Promise.all(files.map(f=>readFile(path.join("src","modules",f),"utf8")));
  for(const text of modules)assert.ok(!/from\s+"\.\/0[2-8]-/.test(text));
});

test("--mcp JSON-RPC initialize and tool call",async()=>{
  const child=spawn(process.execPath,[path.join("dist","modules","01-cli-mcp-entry.js"),"--mcp"],{stdio:["pipe","pipe","pipe"]});
  const responses:string[]=[];
  child.stdout.on("data",(d:Buffer)=>responses.push(d.toString()));
  child.stdin.write(JSON.stringify({jsonrpc:"2.0",id:1,method:"initialize"})+"\n");
  child.stdin.write(JSON.stringify({jsonrpc:"2.0",id:2,method:"tools/call",params:{name:"quest_proof_fill",arguments:{repo:".",demo:true}}})+"\n");
  child.stdin.end();
  await new Promise<void>(resolve=>child.on("close",()=>resolve()));
  const lines=responses.join("").trim().split(/\r?\n/).filter(Boolean);
  assert.equal(JSON.parse(lines[0]??"{}").id,1);
  assert.equal(JSON.parse(lines[1]??"{}").id,2);
  assert.ok(JSON.parse(lines[1]??"{}").result?.content?.[0]?.text);
});

test("--mcp rejects local brandLogo paths",async()=>{
  const child=spawn(process.execPath,[path.join("dist","modules","01-cli-mcp-entry.js"),"--mcp"],{stdio:["pipe","pipe","pipe"]});
  const responses:string[]=[];
  child.stdout.on("data",(d:Buffer)=>responses.push(d.toString()));
  child.stdin.write(JSON.stringify({jsonrpc:"2.0",id:3,method:"tools/call",params:{name:"quest_proof_fill",arguments:{repo:".",demo:true,brandLogo:"C:\\\\secret\\\\logo.png"}}})+"\n");
  child.stdin.end();
  await new Promise<void>(resolve=>child.on("close",()=>resolve()));
  const response=JSON.parse(responses.join("").trim()) as {error?:{code?:number}};
  assert.equal(response.error?.code,-32602);
});
