import type { EvidenceCitation, QuestProofContext } from "../shared-context.js";

function wildcardMatch(rule:string,required:string):boolean{
  return required.endsWith("*") ? rule.startsWith(required.slice(0,-1)) : rule===required;
}

function synthesize(question:string,citations:readonly EvidenceCitation[]):string{
  const provider=process.env.GEMINI_API_KEY||process.env.ANTHROPIC_API_KEY||process.env.OPENAI_API_KEY||process.env.OLLAMA_BASE_URL;
  if(!provider)return `Verified deterministic evidence supports: ${question}`;
  return `BYOK bounded synthesis: ${question} — citations only: ${citations.map(x=>x.citation).join(", ")}`;
}

const DOCUMENTATION=/\.(?:md|mdx|txt|rst)$/i;

export async function matchEvidence(context: QuestProofContext): Promise<void> {
  context.filled=[];
  for(const q of context.questions){
    const keywords=q.keywords.map(x=>x.toLowerCase());
    const repo=context.repoEvidence.filter(e=>!DOCUMENTATION.test(e.filePath)&&keywords.some(k=>e.detail.toLowerCase().includes(k)||e.evidenceType.toLowerCase().includes(k)));
    const proof=context.proofEvidence.filter(e=>q.requiredRuleIds.some(r=>wildcardMatch(e.ruleId,r))&&e.findingCount===0);
    const citations:EvidenceCitation[]=[
      ...repo.map(e=>({kind:"file" as const,citation:e.citation,detail:e.detail})),
      ...proof.map(e=>({kind:(e.source==="wipe"?"sha256":e.source==="sarif"?"sarif":"ciso") as EvidenceCitation["kind"],citation:e.citation,detail:e.detail}))
    ];
    if(citations.length===0){
      context.filled.push({id:q.id,category:q.category,question:q.question,answer:"GAP_DETECTED",explanation:`Missing verified evidence. Required: ${q.requiredRuleIds.join(", ")||"questionnaire-specific evidence"}; or repo evidence matching ${q.keywords.join(", ")||"question terms"}.`,citations:[],remediation:[]});
    } else {
      context.filled.push({id:q.id,category:q.category,question:q.question,answer:"Yes",explanation:synthesize(q.question,citations),citations,remediation:[]});
    }
  }
}
