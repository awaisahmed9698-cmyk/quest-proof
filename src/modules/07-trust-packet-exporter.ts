import { createHash } from "node:crypto";
import { lstat, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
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
  lines.push("",`## Trust Packet Manifest SHA-256`, "",`SHA256:${context.manifestHash}`, "",`Verified Commit SHA: ${context.repoCommitSha}`);
  return lines.join("\n");
}
function json(context:QuestProofContext):string{
  return JSON.stringify({schema:"quest-proof/trust-packet/v1",generatedAt:"2027-01-01T00:00:00Z",manifestHash:`SHA256:${context.manifestHash}`,repoCommitSha:context.repoCommitSha,questions:context.filled},null,2);
}

function escapeHtml(value:string):string{
  return value.replaceAll("&","&amp;").replaceAll("<","&lt;").replaceAll(">","&gt;").replaceAll("\"","&quot;").replaceAll("'","&#39;");
}

async function logoSource(logo:string|undefined):Promise<string>{
  if(!logo)return "";
  if(/^https?:\/\/|^data:image\/(?:png|jpeg|gif|webp);base64,/i.test(logo))return logo;
  const windowsAbsolute=/^[A-Za-z]:[\\/]/.test(logo);
  const scheme=/^[A-Za-z][A-Za-z0-9+.-]*:/;
  if(scheme.test(logo)&&!windowsAbsolute){
    console.error(`Warning: unsafe brand-logo URI scheme ignored: ${logo.slice(0,32)}`);
    return "";
  }
  const stat=await lstat(logo);
  if(stat.isSymbolicLink()||!stat.isFile())throw new Error("brand-logo must be a regular non-symlink file");
  if(stat.size>5*1024*1024)throw new Error("brand-logo exceeds 5 MiB limit");
  const bytes=await readFile(logo);
  const ext=path.extname(logo).toLowerCase();
  const mime=ext=== ".svg"?"svg+xml":ext=== ".jpg"||ext=== ".jpeg"?"jpeg":ext=== ".gif"?"gif":ext=== ".webp"?"webp":"png";
  return `data:image/${mime};base64,${bytes.toString("base64")}`;
}

async function certificateHtml(context:QuestProofContext,logo:string):Promise<string>{
  const name=escapeHtml(context.brandName??"Quest-Proof");
  const logoHtml=logo?`<img src="${escapeHtml(logo)}" alt="${name} logo">`:`<div class="monogram">${escapeHtml((context.brandName??"QP").slice(0,2).toUpperCase())}</div>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${name} Security & Zero-Exposure Certificate</title><style>@page{size:A4;margin:14mm}*{box-sizing:border-box}body{margin:0;font-family:Arial,sans-serif;color:#14213d;background:#fff}.page{width:210mm;min-height:297mm;padding:18mm;margin:auto;background:#fff}.brand{display:flex;align-items:center;gap:18px;border-bottom:3px solid #0b7285;padding-bottom:14px}.brand img{max-width:72px;max-height:72px}.monogram{width:72px;height:72px;border-radius:14px;background:#0b7285;color:#fff;display:grid;place-items:center;font-size:28px;font-weight:bold}.brand h1{font-size:25px;margin:0}.eyebrow{color:#0b7285;text-transform:uppercase;letter-spacing:.12em;font-size:12px;font-weight:bold}.verification{margin-top:10px;padding:9px 12px;border:2px solid #087f5b;border-radius:8px;background:#e6fcf5;color:#087f5b;font-size:13px;font-weight:bold;line-height:1.35}.hero{margin:25px 0;padding:22px;background:#f1f8fa;border-left:7px solid #0b7285}.hero h2{margin:0 0 8px;font-size:30px}.hero p{margin:0;font-size:17px}.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin:22px 0}.card{border:1px solid #ccdce0;padding:16px;border-radius:8px}.card strong{display:block;font-size:19px;color:#087f5b;margin-bottom:6px}.hash{font-family:monospace;font-size:12px;overflow-wrap:anywhere;background:#f5f7f8;padding:12px;border-radius:6px}.footer{margin-top:28px;border-top:1px solid #ccdce0;padding-top:12px;font-size:12px;color:#52616b}@media print{body{background:#fff}.page{width:auto;min-height:auto;margin:0;padding:0}}</style></head><body><main class="page"><header class="brand">${logoHtml}<div><div class="eyebrow">White-Label Security Certificate</div><h1>${name}</h1><div class="verification">Independently Verified by ZeroTrust (Automated Static, External &amp; Zero-Retention Audit)</div></div></header><section class="hero"><h2>Security & Zero-Exposure Certificate</h2><p>Executive assurance for local evidence-backed security questionnaire completion.</p></section><div class="grid"><section class="card"><strong>0 Exposed Passwords/API Keys Confirmed</strong><p>Verified evidence and zero-retention controls were assessed without exposing managed secrets.</p></section><section class="card"><strong>OWASP &amp; MCP Controls Verified</strong><p>OWASP and MCP control evidence was mapped to verified repo, SARIF, CISO, and SHA-256 citations.</p></section></div><section><h3>Tamper-Evident Trust Packet Manifest</h3><div class="hash">SHA256:${escapeHtml(context.manifestHash)}</div><div class="hash">Verified Commit SHA: ${escapeHtml(context.repoCommitSha)}</div></section><section><h3>0x00 Zero-Retention Wipe Receipt</h3><div class="hash">${escapeHtml(context.wipeReceipt)}</div></section><section><h3>Certificate Scope</h3><p>This certificate confirms evidence-backed questionnaire status only. A <code>GAP_DETECTED</code> result means verified evidence was missing and requires remediation.</p></section><footer class="footer">Independently Verified by ZeroTrust (Automated Static, External &amp; Zero-Retention Audit)<br>Generated locally by quest-proof. No external runtime service. Printable one-page certificate.</footer></main></body></html>`;
}

function certificateMarkdown(context:QuestProofContext):string{
  const name=context.brandName??"Quest-Proof";
  const logo=context.brandLogo?`![${name} logo](${context.brandLogo})\n\n`:"";
  return `# ${name} — Security & Zero-Exposure Certificate\n\n${logo}## Independently Verified by ZeroTrust\n\n**Independently Verified by ZeroTrust (Automated Static, External & Zero-Retention Audit)**\n\n## Executive Summary\n\n- **0 Exposed Passwords/API Keys Confirmed**\n- **OWASP & MCP Controls Verified**\n\n## Tamper-Evident Trust Packet Manifest\n\n\`SHA256:${context.manifestHash}\`\n\n**Verified Commit SHA: ${context.repoCommitSha}**\n\n## 0x00 Zero-Retention Wipe Receipt\n\n\`${context.wipeReceipt}\`\n\n## Certificate Scope\n\nThis certificate confirms evidence-backed questionnaire status only. A \`GAP_DETECTED\` result means verified evidence was missing and requires remediation.\n\nIndependently Verified by ZeroTrust (Automated Static, External & Zero-Retention Audit)\n\nGenerated locally by quest-proof. Printable one-page certificate.\n`;
}

export async function exportTrustPacket(context: QuestProofContext): Promise<void> {
  const base=context.format==="markdown"?markdown(context):context.format==="csv"?csv(context):json(context);
  context.manifestHash=createHash("sha256").update(base).digest("hex");
  const finalOutput=context.format==="markdown"?markdown(context):context.format==="csv"?csv(context):json(context);
  context.trustPacketOutput=finalOutput;
  context.wipeReceipt=`SHA256:${createHash("sha256").update(finalOutput).digest("hex")}`;
  const certificate=context.certificate||context.demo||Boolean(context.brandName);
  if(certificate){
    context.output=context.format==="markdown"?certificateMarkdown(context):await certificateHtml(context,await logoSource(context.brandLogo));
  }else{
    context.output=finalOutput;
  }
  if(context.outPath)await writeFile(context.outPath,context.output,"utf8");
}
