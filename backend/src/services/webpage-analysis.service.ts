import {
  WebpageAnalysisRequest,
  WebpageAnalysisResponse,
  ClassificationLevel,
  SeverityLevel,
  LayerResult,
} from '../types/index.js';
import { UrlAnalysisService } from './url-analysis.service.js';
import { AiAnalysisService } from './ai-analysis.service.js';

const SENSITIVE_BRANDS = [
  'paypal', 'microsoft', 'google', 'apple', 'amazon', 'chase',
  'wellsfargo', 'bankofamerica', 'netflix', 'facebook', 'instagram', 'github'
];

export class WebpageAnalysisService {
  private urlService = new UrlAnalysisService();
  private aiService = new AiAnalysisService();

  /**
   * Analyzes website structure, DOM form actions, password fields, and text content.
   * NEVER collects password values, credentials, or session cookies.
   */
  public async analyzeWebpage(req: WebpageAnalysisRequest): Promise<WebpageAnalysisResponse> {
    const reasons: string[] = [];
    const formFindings: string[] = [];
    const brandSpoofFindings: string[] = [];
    const layers: LayerResult[] = [];

    // 1. URL Analysis Layer
    const urlOut = this.urlService.analyzeLinks([{ text: req.pageTitle || req.url, href: req.url }]);
    const urlLayer = this.urlService.toLayerResult(urlOut);
    layers.push(urlLayer);
    if (urlOut.reasons.length > 0) {
      reasons.push(...urlOut.reasons);
    }

    // 2. DOM Form Security Layer (Password & Payment collection inspection)
    let formScore = 0;
    const hasForms = Boolean(req.forms && req.forms.length > 0);
    if (req.forms && req.forms.length > 0) {
      const hostname = req.hostname.toLowerCase();

      // Check if password or payment is collected over unencrypted or foreign action targets
      for (const form of req.forms) {
        const action = (form.action || '').trim().toLowerCase();
        if (form.hasPasswordField) {
          if (action.startsWith('http://') || req.url.startsWith('http://')) {
            formScore += 65;
            const msg = 'Critical: Password field submits or resides on unencrypted HTTP page.';
            formFindings.push(msg);
            reasons.push(msg);
          } else if (action && !action.startsWith('/') && !action.includes(hostname) && !action.startsWith('#')) {
            formScore += 50;
            const msg = `Suspicious: Password form submits to third-party host (${action.slice(0, 50)}).`;
            formFindings.push(msg);
            reasons.push(msg);
          } else {
            formFindings.push('Detected standard login authentication form.');
          }
        }

        if (form.hasCreditCardField) {
          formScore += 35;
          const msg = 'Form requests payment card details.';
          formFindings.push(msg);
          reasons.push(msg);
        }
      }
    }

    // 3. Brand vs Hostname Mismatch Layer (Fake Website Detection)
    let brandScore = 0;
    const lowerTitle = (req.pageTitle || '').toLowerCase();
    const lowerText = (req.visibleText || '').toLowerCase();
    const cleanHost = req.hostname.toLowerCase();

    for (const brand of SENSITIVE_BRANDS) {
      const brandMentioned = lowerTitle.includes(brand) || lowerText.includes(`${brand} login`) || lowerText.includes(`${brand} security`);
      const isOfficialDomain = cleanHost.endsWith(`${brand}.com`) || cleanHost === `${brand}.com` || cleanHost.endsWith(`.${brand}.org`);

      if (brandMentioned && !isOfficialDomain) {
        brandScore += 60;
        brandSpoofFindings.push(`Brand Impersonation: Page claims to be "${brand.toUpperCase()}" but resides on unregistered host "${cleanHost}".`);
        reasons.push(`🚩 FAKE WEBSITE RED FLAG: Impersonates ${brand.toUpperCase()} on illegitimate domain "${cleanHost}".`);
        break;
      }
    }

    // Form & Brand Layer (skip when URL-only scan has neither DOM forms nor brand findings)
    const domInspectionScore = Math.min(100, formScore + brandScore);
    const hasDomEvidence = hasForms || brandScore > 0 || formFindings.length > 0;
    layers.push({
      layerName: 'WEBPAGE_DOM_SECURITY',
      status: hasDomEvidence ? 'SUCCESS' : 'SKIPPED',
      score: domInspectionScore,
      weight: 0.35,
      reasons: [...formFindings, ...brandSpoofFindings],
    });

    // 4. LLM Semantic Text Analysis (Safe content evaluation)
    const llmFindings: string[] = [];
    if (req.visibleText && req.visibleText.length > 50) {
      const aiResult = await this.aiService.analyze({
        sender: req.hostname,
        subject: req.pageTitle || 'Webpage Analysis',
        body: req.visibleText.slice(0, 2000),
        links: (req.links || []).slice(0, 10),
        attachments: [],
      });

      if (aiResult && aiResult.analysisStatus === 'SUCCESS') {
        llmFindings.push(...aiResult.reasons);
        if (aiResult.reasons.length > 0) {
          reasons.push(...aiResult.reasons.map((r) => `[LLM Web] ${r}`));
        }
      }

      layers.push(this.aiService.toLayerResult(aiResult));
    }

    // Combine Weighted Scores
    let totalWeight = 0;
    let weightedSum = 0;
    for (const l of layers) {
      if (l.status === 'SUCCESS') {
        weightedSum += l.score * l.weight;
        totalWeight += l.weight;
      }
    }

    let finalScore = totalWeight > 0 ? Math.round(weightedSum / totalWeight) : 0;

    // Preserve lexical URL risk floor so URL-only or clean DOM does not dilute malicious URLs
    finalScore = Math.max(finalScore, urlOut.score);

    // Hard emergency security overrides for confirmed phishing websites
    if (brandScore >= 60 || (formScore >= 65 && brandScore > 0)) {
      finalScore = Math.max(finalScore, 85);
    } else if (formScore >= 50) {
      finalScore = Math.max(finalScore, 65);
    }

    finalScore = Math.min(100, Math.max(0, finalScore));
    const classification = this.getClassification(finalScore);
    const severity = this.getSeverity(finalScore);
    const recommendation = this.getRecommendation(classification);

    return {
      url: req.url,
      hostname: req.hostname,
      classification,
      riskScore: finalScore,
      confidence: 0.94,
      severity,
      reasons: Array.from(new Set(reasons)),
      recommendation,
      timestamp: new Date().toISOString(),
      analysisStatus: 'COMPLETE',
      layerResults: layers,
      formFindings,
      brandSpoofFindings,
      llmFindings,
    };
  }

  private getClassification(score: number): ClassificationLevel {
    if (score >= 80) return 'PHISHING';
    if (score >= 60) return 'HIGH_RISK';
    if (score >= 40) return 'SUSPICIOUS';
    if (score >= 20) return 'SPAM';
    return 'SAFE';
  }

  private getSeverity(score: number): SeverityLevel {
    if (score >= 80) return 'CRITICAL';
    if (score >= 60) return 'HIGH';
    if (score >= 35) return 'MEDIUM';
    return 'LOW';
  }

  private getRecommendation(classification: ClassificationLevel): string {
    switch (classification) {
      case 'PHISHING':
        return 'CRITICAL: Do NOT enter passwords, phone numbers, or credit card info. Leave this site immediately.';
      case 'HIGH_RISK':
        return 'WARNING: This site exhibits deceptive domain or credential collection indicators. Proceed with extreme caution.';
      case 'SUSPICIOUS':
        return 'Caution: Verify the URL domain independently before interacting with this web portal.';
      case 'SAFE':
      default:
        return 'Webpage appears clean. Continue following standard internet browsing safety.';
    }
  }
}

