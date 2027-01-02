export interface QuestionnaireQuestion {
  id: string;
  category: string;
  question: string;
  keywords: readonly string[];
  requiredRuleIds: readonly string[];
}

export interface EvidenceCitation {
  kind: "file" | "sarif" | "ciso" | "sha256";
  citation: string;
  detail: string;
}

export interface RepoEvidence {
  filePath: string;
  lineNumber: number;
  evidenceType: string;
  detail: string;
  citation: string;
}

export interface ProofEvidence {
  source: "sarif" | "ciso" | "wipe";
  ruleId: string;
  findingCount: number;
  citation: string;
  detail: string;
}

export interface FilledQuestion {
  id: string;
  category: string;
  question: string;
  answer: "Yes" | "No" | "GAP_DETECTED";
  explanation: string;
  citations: EvidenceCitation[];
  remediation: string[];
}

export interface QuestProofContext {
  repoPath: string;
  questionnairePath?: string;
  sarifPaths: string[];
  cisoPath?: string;
  brandName?: string;
  brandLogo?: string;
  certificate: boolean;
  format: "csv" | "markdown" | "json";
  outPath?: string;
  demo: boolean;
  questions: QuestionnaireQuestion[];
  repoEvidence: RepoEvidence[];
  proofEvidence: ProofEvidence[];
  filled: FilledQuestion[];
  output: string;
  trustPacketOutput: string;
  manifestHash: string;
  repoCommitSha: string;
  scannedTreeSha256: string;
  wipeReceipt: string;
  sensitiveBuffers: Uint8Array[];
  tempFiles: string[];
}

export function createContext(overrides: Partial<QuestProofContext>): QuestProofContext {
  return {
    repoPath: overrides.repoPath ?? ".",
    ...(overrides.questionnairePath ? { questionnairePath: overrides.questionnairePath } : {}),
    sarifPaths: overrides.sarifPaths ?? [],
    ...(overrides.cisoPath ? { cisoPath: overrides.cisoPath } : {}),
    ...(overrides.brandName ? { brandName: overrides.brandName } : {}),
    ...(overrides.brandLogo ? { brandLogo: overrides.brandLogo } : {}),
    certificate: overrides.certificate ?? false,
    format: overrides.format ?? "json",
    ...(overrides.outPath ? { outPath: overrides.outPath } : {}),
    demo: overrides.demo ?? false,
    questions: overrides.questions ?? [],
    repoEvidence: overrides.repoEvidence ?? [],
    proofEvidence: overrides.proofEvidence ?? [],
    filled: overrides.filled ?? [],
    output: overrides.output ?? "",
    trustPacketOutput: overrides.trustPacketOutput ?? "",
    manifestHash: overrides.manifestHash ?? "",
    repoCommitSha: overrides.repoCommitSha ?? "non-git-snapshot",
    scannedTreeSha256: overrides.scannedTreeSha256 ?? "",
    wipeReceipt: overrides.wipeReceipt ?? "",
    sensitiveBuffers: overrides.sensitiveBuffers ?? [],
    tempFiles: overrides.tempFiles ?? []
  };
}
