import { LayerResult } from '../types/index.js';
import { UrlAnalysisService } from './url-analysis.service.js';

export interface QrExtractionResult {
  source: string;
  decodedUrl?: string;
  hasQr: boolean;
  score: number;
  reasons: string[];
}

export class QrAnalysisService {
  private urlService = new UrlAnalysisService();

  /**
   * Safely analyzes decoded QR text / URLs or mock QR patterns from image payloads.
   * NEVER visits the decoded destination.
   */
  public analyzeQrPayload(source: string, decodedContent?: string): QrExtractionResult {
    if (!decodedContent || !decodedContent.trim()) {
      return {
        source,
        hasQr: false,
        score: 0,
        reasons: [],
      };
    }

    const trimmed = decodedContent.trim();
    const isUrl = /^https?:\/\/[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}/i.test(trimmed);
    const reasons: string[] = [];
    let score = 0;

    if (isUrl) {
      reasons.push(`[QR] Embedded QR code decoded: Points to destination "${trimmed}".`);
      const urlAnalysis = this.urlService.analyzeLinks([{ text: trimmed, href: trimmed }]);

      // QR lures directing to external URLs carry an intrinsic quishing obfuscation penalty
      score = Math.max(35, urlAnalysis.score + 15);
      reasons.push(...urlAnalysis.reasons);
      if (urlAnalysis.score >= 40) {
        reasons.push(`[QR] HIGH THREAT: QR code directs recipient to suspicious credential harvest destination.`);
      }
    } else {
      reasons.push(`[QR] QR code contains non-URL text payload: "${trimmed.slice(0, 100)}"`);
      score = 10;
    }

    return {
      source,
      decodedUrl: isUrl ? trimmed : undefined,
      hasQr: true,
      score: Math.min(100, score),
      reasons,
    };
  }

  public toLayerResult(result: QrExtractionResult): LayerResult {
    return {
      layerName: 'QR_SECURITY',
      status: result.hasQr ? 'SUCCESS' : 'SKIPPED',
      score: result.score,
      weight: 0.15,
      reasons: result.reasons,
    };
  }
}

