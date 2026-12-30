import { LayerResult } from '../types/index.js';
import { UrlAnalysisService } from './url-analysis.service.js';

export interface AttachmentAnalysisResult {
  filename: string;
  mimeType?: string;
  size?: number;
  riskScore: number;
  reasons: string[];
  isSafe: boolean;
  extractedUrls: string[];
}

export interface AttachmentBatchOutput {
  score: number;
  reasons: string[];
  findings: AttachmentAnalysisResult[];
}

const HIGH_RISK_EXTENSIONS = new Set([
  '.exe', '.scr', '.bat', '.cmd', '.vbs', '.js', '.wsf', '.cpl',
  '.iso', '.img', '.ps1', '.jar', '.hta', '.dll', '.zip.exe', '.pdf.exe'
]);

const SUSPICIOUS_SCRIPT_PATTERNS = [
  /javascript:/i,
  /<script/i,
  /powershell/i,
  /cmd\.exe/i,
  /WScript\.Shell/i,
  /autoopen\(\)/i,
  /document\.write/i,
];

export class AttachmentAnalysisService {
  private urlService = new UrlAnalysisService();

  /**
   * Safely inspects file metadata and sanitized text/payload.
   * NEVER executes macros, binaries, or active content.
   */
  public analyzeAttachments(
    attachments: Array<{ filename: string; mimeType?: string; size?: number; base64Content?: string }>
  ): AttachmentBatchOutput {
    if (!attachments || attachments.length === 0) {
      return { score: 0, reasons: [], findings: [] };
    }

    const findings: AttachmentAnalysisResult[] = [];
    const aggregatedReasons: string[] = [];
    let maxRisk = 0;

    for (const att of attachments) {
      const name = (att.filename || '').toLowerCase();
      const reasons: string[] = [];
      let score = 0;
      const extractedUrls: string[] = [];

      // 1. Double extension detection
      if (name.match(/\.(pdf|doc|docx|jpg|png|xlsx|txt)\.(exe|scr|vbs|bat|js|iso|hta)$/i)) {
        score += 85;
        reasons.push(`Dangerous double file extension detected (${att.filename}) designed to mask executable payload.`);
      }

      // 2. High risk binary/executable check
      for (const ext of HIGH_RISK_EXTENSIONS) {
        if (name.endsWith(ext)) {
          score += 75;
          reasons.push(`Attachment uses dangerous executable or script format (${ext}).`);
          break;
        }
      }

      // 3. Inspect base64 text snippet if provided safely
      if (att.base64Content) {
        try {
          const textSnippet = Buffer.from(att.base64Content.slice(0, 10000), 'base64').toString('utf-8', 0, 5000);
          
          for (const pattern of SUSPICIOUS_SCRIPT_PATTERNS) {
            if (pattern.test(textSnippet)) {
              score += 40;
              reasons.push(`Suspicious macro/script directive pattern identified inside attachment structure.`);
              break;
            }
          }

          // Extract URLs safely inside document text
          const urlMatches = textSnippet.match(/https?:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}[^\s"'>]*/g);
          if (urlMatches) {
            for (const u of urlMatches.slice(0, 5)) {
              extractedUrls.push(u);
            }
            if (urlMatches.length > 0) {
              const urlOut = this.urlService.analyzeLinks(extractedUrls.map((u) => ({ text: u, href: u })));
              if (urlOut.score > 30) {
                score += Math.min(50, urlOut.score);
                reasons.push(`Attachment embeds suspicious URL destination: ${extractedUrls[0]}`);
              }
            }
          }
        } catch {
          // Non-fatal parse failure
        }
      }

      const cappedScore = Math.min(100, score);
      findings.push({
        filename: att.filename,
        mimeType: att.mimeType,
        size: att.size,
        riskScore: cappedScore,
        reasons,
        isSafe: cappedScore < 30,
        extractedUrls,
      });

      if (reasons.length > 0) {
        aggregatedReasons.push(...reasons);
      }
      if (cappedScore > maxRisk) {
        maxRisk = cappedScore;
      }
    }

    return {
      score: maxRisk,
      reasons: Array.from(new Set(aggregatedReasons)),
      findings,
    };
  }

  public toLayerResult(output: AttachmentBatchOutput): LayerResult {
    return {
      layerName: 'ATTACHMENT_SECURITY',
      status: 'SUCCESS',
      score: output.score,
      weight: 0.15,
      reasons: output.reasons,
    };
  }
}

