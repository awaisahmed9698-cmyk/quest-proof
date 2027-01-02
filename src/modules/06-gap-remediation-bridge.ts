import type { QuestProofContext } from "../shared-context.js";

export async function bridgeGaps(context: QuestProofContext): Promise<void> {
  for(const item of context.filled){
    if(item.answer==="GAP_DETECTED"){
      item.remediation=[
        "npx safe-patch@0.3.2 scan .",
        "npx --yes @awaisahmed9698/edge-guard@0.1.5 scan <url> --format sarif --out edge-guard.sarif"
      ];
    }
  }
}
