import { LayerResult, EmailAnalysisRequest } from '../types/index.js';

export interface AuthAnalysisOutput {
  status: 'SUCCESS' | 'UNAVAILABLE';
  spf: 'PASS' | 'FAIL' | 'SOFTFAIL' | 'NONE' | 'UNKNOWN';
  dkim: 'PASS' | 'FAIL' | 'NONE' | 'UNKNOWN';
  dmarc: 'PASS' | 'FAIL' | 'NONE' | 'UNKNOWN';
  score: number;
  reasons: string[];
}

export class AuthAnalysisService {
  /**
   * Analyzes SPF, DKIM, and DMARC metadata only when legitimately accessible.
   * If metadata is absent (e.g., inaccessible to extension DOM), returns UNAVAILABLE.
   * Does NOT treat missing headers as conclusive proof of phishing.
   */
  public analyze(email: EmailAnalysisRequest): AuthAnalysisOutput {
    const meta = email.authMetadata;

    if (!meta || (!meta.spf && !meta.dkim && !meta.dmarc)) {
      return {
        status: 'UNAVAILABLE',
        spf: 'UNKNOWN',
        dkim: 'UNKNOWN',
        dmarc: 'UNKNOWN',
        score: 0,
        reasons: ['Email authentication headers (SPF/DKIM/DMARC) are not accessible for this message.'],
      };
    }

    const spf = meta.spf || 'UNKNOWN';
    const dkim = meta.dkim || 'UNKNOWN';
    const dmarc = meta.dmarc || 'UNKNOWN';

    let score = 0;
    const reasons: string[] = [];

    // Evaluate DMARC
    if (dmarc === 'FAIL') {
      score += 40;
      reasons.push('DMARC verification failed: message sender does not align with domain policy.');
    } else if (dmarc === 'PASS') {
      reasons.push('DMARC verification passed.');
    }

    // Evaluate SPF
    if (spf === 'FAIL') {
      score += 25;
      reasons.push('SPF verification failed: sending server is not authorized for this domain.');
    } else if (spf === 'SOFTFAIL') {
      score += 15;
      reasons.push('SPF softfail: sending server is questionable for this domain.');
    } else if (spf === 'PASS') {
      reasons.push('SPF verification passed.');
    }

    // Evaluate DKIM
    if (dkim === 'FAIL') {
      score += 25;
      reasons.push('DKIM signature verification failed: message body or headers were modified in transit.');
    } else if (dkim === 'PASS') {
      reasons.push('DKIM cryptographic signature verified.');
    }

    return {
      status: 'SUCCESS',
      spf,
      dkim,
      dmarc,
      score: Math.min(100, score),
      reasons,
    };
  }

  public toLayerResult(output: AuthAnalysisOutput): LayerResult {
    if (output.status === 'UNAVAILABLE') {
      return {
        layerName: 'EMAIL_AUTHENTICATION',
        status: 'UNAVAILABLE',
        score: 0,
        weight: 0.1,
        reasons: output.reasons,
      };
    }

    return {
      layerName: 'EMAIL_AUTHENTICATION',
      status: 'SUCCESS',
      score: output.score,
      weight: 0.1,
      reasons: output.reasons,
    };
  }
}

