import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import type { QuestProofContext } from "../shared-context.js";

function csvCell(value:string):string{return `"${value.replaceAll("\"","\"\"")}"`;}
function csv(context:QuestProofContext):string{
  const header=["id","category","question","answer","explanation","citations","remediation"];
  const rows=context.filled.map(x=>[x.id,x.category,x.question,x.answer,x.explanation,x.citations.map(c=>c.citation).join("|"),x.remediation.join("|")].map(csvCell).join(","));
  return [header.join(","),...rows].join("\n");
}
function markdown(context:QuestProofContext):string{
  const lines=["# Quest-Proof Trust Packet","","| ID | Category | Question | Answer | Evidence |","|---|---|---|---|---|"];
  for(const x of context.filled)lines.push(`| ${x.id} | ${x.category} | ${x.question.replaceAll("|","\\|")} | ${x.answer} | ${x.citations.map(c=>c.citation).join(", ")||"GAP_DETECTED"} |`);
  lines.push("",`## Trust Packet Manifest SHA-256`, "",`SHA256:${context.manifestHash}`);
  return lines.join("\n");
}
function json(context:QuestProofContext):string{
  return JSON.stringify({schema:"quest-proof/trust-packet/v1",generatedAt:"2027-01-01T00:00:00Z",manifestHash:`SHA256:${context.manifestHash}`,questions:context.filled},null,2);
}

export async function exportTrustPacket(context: QuestProofContext): Promise<void> {
  const base=context.format==="markdown"?markdown(context):context.format==="csv"?csv(context):json(context);
  context.manifestHash=createHash("sha256").update(base).digest("hex");
  const finalOutput=context.format==="markdown"?markdown(context):context.format==="csv"?csv(context):json(context);
  context.output=finalOutput;
  if(context.outPath)await writeFile(context.outPath,finalOutput,"utf8");
}
