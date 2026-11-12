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

export interface EmailAnalysisRequest {
  sender: string;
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
  messageHash?: string;
  /** Authentication metadata — only set when legitimately available, otherwise omit */
  authMetadata?: {
    spf?: 'PASS' | 'FAIL' | 'SOFTFAIL' | 'NONE' | 'UNKNOWN';
    dkim?: 'PASS' | 'FAIL' | 'NONE' | 'UNKNOWN';
    dmarc?: 'PASS' | 'FAIL' | 'NONE' | 'UNKNOWN';
  };
}

export interface EmailAnalysisResponse {
  id?: string;
  messageHash: string;
  classification: ClassificationLevel;
  riskScore: number;
  confidence: number;
  severity: SeverityLevel;
  reasons: string[];
  recommendation: string;
  timestamp: string;
  isAiAnalyzed: boolean;
  /** Status of the full analysis — PARTIAL/DEGRADED when any layer failed */
  analysisStatus: AnalysisStatus;
  /** Per-layer breakdown of detection results */
  layerResults: LayerResult[];
  /** Model identifiers used in this analysis */
  modelVersions: {
    rules: string;
    llm?: string;
    ml?: string;
  };
}

export interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: string;
}


