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
    base64Content?: string;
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
  attachmentFindings?: Array<{
    filename: string;
    riskScore: number;
    reasons: string[];
    isSafe: boolean;
    extractedUrls?: string[];
  }>;
  qrFindings?: Array<{
    source: string;
    decodedUrl?: string;
    urlAnalysis?: {
      score: number;
      reasons: string[];
    };
  }>;
}

// --- WebFrame & Webpage Analysis Interfaces ---

export interface WebpageAnalysisRequest {
  url: string;
  hostname: string;
  pageTitle?: string;
  visibleText?: string;
  links?: Array<{ text: string; href: string }>;
  forms?: Array<{
    action: string;
    method?: string;
    hasPasswordField: boolean;
    hasCreditCardField?: boolean;
    inputTypes: string[];
  }>;
}

export interface WebpageAnalysisResponse {
  id?: string;
  url: string;
  hostname: string;
  classification: ClassificationLevel;
  riskScore: number;
  confidence: number;
  severity: SeverityLevel;
  reasons: string[];
  recommendation: string;
  timestamp: string;
  analysisStatus: AnalysisStatus;
  layerResults: LayerResult[];
  formFindings?: string[];
  brandSpoofFindings?: string[];
  llmFindings?: string[];
}

export interface AssistantChatRequest {
  query: string;
  contextType?: 'EMAIL' | 'WEBPAGE' | 'GENERAL';
  contextData?: {
    classification?: string;
    riskScore?: number;
    reasons?: string[];
    senderOrUrl?: string;
    reputation?: string;
  };
}

export interface AssistantChatResponse {
  answer: string;
  groundedFacts: string[];
  suggestedAction: string;
  timestamp: string;
}

export interface ThreatLookupRequest {
  target: string;
  type?: 'DOMAIN' | 'URL' | 'IP';
}

export interface ThreatLookupResponse {
  target: string;
  reputation: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS' | 'UNKNOWN';
  categories: string[];
  riskScore: number;
  reasons: string[];
}

export interface ApiResponse<T> {
  success: boolean;
  data?: T;
  error?: string;
  timestamp: string;
}
