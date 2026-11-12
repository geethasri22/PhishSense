export type ClassificationLevel = 'SAFE' | 'SPAM' | 'SUSPICIOUS' | 'HIGH_RISK' | 'PHISHING';
export type SeverityLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type LayerStatus = 'SUCCESS' | 'UNAVAILABLE' | 'ERROR' | 'SKIPPED';
export type AnalysisStatus = 'COMPLETE' | 'PARTIAL' | 'DEGRADED' | 'LOCAL_ONLY';

export interface LayerResult {
  layerName: string;
  status: LayerStatus;
  score: number;
  weight: number;
  reasons: string[];
  error?: string;
}

export interface EmailData {
  id?: string;
  sender: string;
  senderName?: string;
  subject: string;
  body: string;
  links: Array<{
    text: string;
    href: string;
  }>;
  attachments: Array<{
    filename: string;
    mimeType?: string;
    size?: number;
  }>;
  authMetadata?: {
    spf?: 'PASS' | 'FAIL' | 'SOFTFAIL' | 'NONE' | 'UNKNOWN';
    dkim?: 'PASS' | 'FAIL' | 'NONE' | 'UNKNOWN';
    dmarc?: 'PASS' | 'FAIL' | 'NONE' | 'UNKNOWN';
  };
}

export interface SecurityAnalysisResult {
  messageHash: string;
  classification: ClassificationLevel;
  riskScore: number;
  confidence: number;
  severity: SeverityLevel;
  reasons: string[];
  recommendation: string;
  timestamp: string;
  isAiAnalyzed: boolean;
  userDecision?: 'NONE' | 'MARKED_SAFE' | 'REPORTED' | 'IGNORED';
  /** The flagged sender address of the email being analysed */
  sender?: string;
  /** The Gmail inbox account currently viewing the email */
  inboxAccount?: string;
  /** Status of the full analysis — PARTIAL/DEGRADED when any layer failed */
  analysisStatus?: AnalysisStatus;
  /** Per-layer breakdown of detection results */
  layerResults?: LayerResult[];
  /** Model identifiers used in this analysis */
  modelVersions?: {
    rules: string;
    llm?: string;
    ml?: string;
  };
  /** Detailed semantic indicators with quotes */
  indicators?: Array<{
    type: string;
    description: string;
    excerpt?: string;
    severity: string;
  }>;
  /** Granular URL findings */
  urlFindings?: Array<{
    url: string;
    rule: string;
    evidence: string;
    severity: string;
  }>;
  /** Authentication status */
  authStatus?: {
    spf?: string;
    dkim?: string;
    dmarc?: string;
  };
}

export interface UserSettings {
  autoScanning: boolean;
  aiAnalysisEnabled: boolean;
  urlAnalysisEnabled: boolean;
  attachmentAnalysisEnabled: boolean;
  showWarnings: boolean;
  showExplanations: boolean;
  reportConfirmation: boolean;
  privacyMode: boolean;
  trustedSenders: string[];
  blockedSenders: string[];
}

export interface SecurityStats {
  totalScanned: number;
  safeCount: number;
  spamCount: number;
  suspiciousCount: number;
  highRiskCount: number;
  phishingCount: number;
  reportsCount: number;
  markedSafeCount: number;
}
