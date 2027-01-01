import { readFile } from "node:fs/promises";
import type { QuestProofContext, QuestionnaireQuestion } from "../shared-context.js";

export const BUILTIN_QUESTIONS: readonly QuestionnaireQuestion[] = [
  { id:"Q-001", category:"Encryption/TLS", question:"Are TLS and encryption controls verified?", keywords:["tls","encrypt","https","certificate"], requiredRuleIds:["TLS-HEADER-*"] },
  { id:"Q-002", category:"Secrets Management", question:"Are secrets loaded from environment/config and never hardcoded?", keywords:["process.env","secret","credential","dotenv"], requiredRuleIds:["VIBE-LEAK-*"] },
  { id:"Q-003", category:"SSRF/Network Isolation", question:"Is outbound network access isolated and SSRF protected?", keywords:["network=none","ssrf","network isolation","fetch"], requiredRuleIds:["OWASP-A10"] },
  { id:"Q-004", category:"SQL/Injection Prevention", question:"Are SQL queries parameterized and injection prevented?", keywords:["parameterized","prepare","sql","injection"], requiredRuleIds:["OWASP-A03"] },
  { id:"Q-005", category:"Docker Sandbox Hardening", question:"Are Docker sandboxes hardened with read-only and no-network flags?", keywords:["--read-only","--network=none","docker","sandbox"], requiredRuleIds:["OWASP-A05"] },
  { id:"Q-006", category:"MCP Tool Poisoning", question:"Are MCP tool descriptions and inputs checked against poisoning?", keywords:["mcp","tool poisoning","MCP-001","description"], requiredRuleIds:["MCP-001"] },
  { id:"Q-007", category:"MCP Schema Rug-Pull Pinning", question:"Are MCP schemas pinned and rug-pull changes detected?", keywords:["schema","rug-pull","pin","MCP-002"], requiredRuleIds:["MCP-002"] },
  { id:"Q-008", category:"Cross-Tool Taint Chains", question:"Are cross-tool taint chains tracked and blocked?", keywords:["taint","cross-tool","chain","MCP-004"], requiredRuleIds:["MCP-004"] },
  { id:"Q-009", category:"Supply-Chain Pinning", question:"Are dependencies and tool versions pinned?", keywords:["lockfile","pin","sha","MCP-005","package-lock"], requiredRuleIds:["MCP-005"] },
  { id:"Q-010", category:"Zero Data Retention", question:"Is zero-retention 0x00 wipe verified with SHA-256 receipt?", keywords:["0x00","wipe","zero retention","sha256"], requiredRuleIds:["0x00"] },
  { id:"Q-011", category:"CI Security", question:"Are CI security workflows present?", keywords:["ci","security","workflow","codeql"], requiredRuleIds:["OWASP-*"] },
  { id:"Q-012", category:"Strict TypeScript", question:"Is strict TypeScript with noUncheckedIndexedAccess enforced?", keywords:["strict","noUncheckedIndexedAccess","typescript"], requiredRuleIds:["OWASP-*"] },
  { id:"Q-013", category:"Shell Execution", question:"Is shell execution prohibited and execFile shell:false used?", keywords:["execFile","shell:false","child_process","shell"], requiredRuleIds:["OWASP-A03"] },
  { id:"Q-014", category:"AI Governance", question:"Are AI/MCP actions bounded to verified evidence?", keywords:["ai","governance","byok","evidence","citation"], requiredRuleIds:["MCP-001","MCP-004"] },
  { id:"Q-015", category:"Trust Packet", question:"Is a tamper-evident SHA-256 trust packet manifest generated?", keywords:["manifest","sha256","trust packet","tamper"], requiredRuleIds:["0x00","MCP-005"] }
];

function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i=0;i<text.length;i++) {
    const c=text[i] ?? "";
    if (quoted) {
      if(c==="\"" && text[i+1]==="\""){field+="\"";i++;} else if(c==="\""){quoted=false;} else {field+=c;}
    } else if(c==="\"" && field===""){quoted=true;} else if(c===","){row.push(field);field="";}
    else if(c==="\n"){row.push(field);field="";rows.push(row);row=[];}
    else if(c==="\r"){if(text[i+1]==="\n"){i++;}row.push(field);field="";rows.push(row);row=[];}
    else field+=c;
  }
  row.push(field); rows.push(row); return rows;
}

function parseJson(text:string): QuestionnaireQuestion[] {
  const value: unknown=JSON.parse(text);
  if(!Array.isArray(value)) throw new Error("JSON questionnaire must be an array");
  return value.map((v,index)=>{
    if(typeof v!== "object" || v===null) throw new Error(`Question ${index} is not an object`);
    const o=v as Record<string,unknown>;
    const id=typeof o.id==="string"?o.id:"";
    const category=typeof o.category==="string"?o.category:"";
    const question=typeof o.question==="string"?o.question:"";
    const keywords=Array.isArray(o.keywords)?o.keywords.filter((x):x is string=>typeof x==="string"):[];
    const requiredRuleIds=Array.isArray(o.requiredRuleIds)?o.requiredRuleIds.filter((x):x is string=>typeof x==="string"):[];
    if(!id||!question) throw new Error(`Question ${index} lacks id/question`);
    return {id,category,question,keywords,requiredRuleIds};
  });
}

function parseMarkdown(text:string): QuestionnaireQuestion[] {
  return text.split(/\r?\n/).filter(line=>/^\s*[-*]\s+/.test(line)||/^\s*\d+[.)]\s+/.test(line)).map((line,index)=>{
    const question=line.replace(/^\s*(?:[-*]|\d+[.)])\s+/,"").trim();
    return {id:`MD-${String(index+1).padStart(3,"0")}`,category:"Vendor",question,keywords:question.toLowerCase().split(/[^a-z0-9]+/).filter(x=>x.length>3),requiredRuleIds:[]};
  });
}

export async function parseQuestionnaire(context: QuestProofContext): Promise<void> {
  if(context.demo || !context.questionnairePath){context.questions=[...BUILTIN_QUESTIONS];return;}
  const text=await readFile(context.questionnairePath,"utf8");
  const lower=context.questionnairePath.toLowerCase();
  if(lower.endsWith(".json")) context.questions=parseJson(text);
  else if(lower.endsWith(".csv")){
    const rows=parseCsv(text);
    const header=rows[0]?.map(x=>x.trim().toLowerCase())??[];
    context.questions=rows.slice(1).filter(r=>r.some(x=>x.trim())).map((r,index)=>{
      const get=(name:string)=>r[header.indexOf(name)]?.trim()??"";
      const keywords=get("keywords").split("|").filter(Boolean);
      const rules=get("required_rule_ids").split("|").filter(Boolean);
      return {id:get("id")||`CSV-${index+1}`,category:get("category"),question:get("question"),keywords,requiredRuleIds:rules};
    });
  } else if(lower.endsWith(".md")) context.questions=parseMarkdown(text);
  else throw new Error("Questionnaire extension must be .csv, .json, or .md");
}
