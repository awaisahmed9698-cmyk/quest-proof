import { createHash } from "node:crypto";
import { unlink, writeFile } from "node:fs/promises";
import type { QuestProofContext } from "../shared-context.js";

export async function wipeZeroRetention(context: QuestProofContext, printReceipt=true): Promise<void> {
  const payload=Buffer.from(context.trustPacketOutput||context.output,"utf8");
  const hash=context.wipeReceipt.startsWith("SHA256:")?context.wipeReceipt.slice(7):createHash("sha256").update(payload).digest("hex");
  for(const buffer of context.sensitiveBuffers)buffer.fill(0);
  for(const file of context.tempFiles){
    try{
      await writeFile(file,Buffer.alloc(64,0));
      await unlink(file);
    }catch(error){
      if((error as NodeJS.ErrnoException).code!=="ENOENT")throw error;
    }
  }
  context.sensitiveBuffers.length=0;
  context.tempFiles.length=0;
  context.repoEvidence.length=0;
  context.proofEvidence.length=0;
  context.filled.length=0;
  context.wipeReceipt=`SHA256:${hash}`;
  if(printReceipt)process.stdout.write(`${context.wipeReceipt}\n`);
}
