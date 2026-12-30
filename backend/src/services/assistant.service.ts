import {
  AssistantChatRequest,
  AssistantChatResponse,
  ThreatLookupRequest,
  ThreatLookupResponse,
} from '../types/index.js';

export class AssistantService {
  /**
   * Responds to user queries regarding email/web threats grounded strictly in factual analysis records.
   */
  public generateAnswer(req: AssistantChatRequest): AssistantChatResponse {
    const query = req.query.toLowerCase();
    const context = req.contextData || {};
    const facts: string[] = [];
    let answer = '';
    let suggestedAction = 'Review analysis forensic indicators in PhishSense Dashboard.';

    if (context.senderOrUrl) {
      facts.push(`Target entity: ${context.senderOrUrl}`);
    }
    if (context.classification) {
      facts.push(`Threat classification: ${context.classification} (${context.riskScore || 0}/100)`);
    }
    if (context.reasons && context.reasons.length > 0) {
      facts.push(`Key indicators: ${context.reasons.slice(0, 3).join('; ')}`);
    }

    if (query.includes('why') && (query.includes('flagged') || query.includes('suspicious') || query.includes('phishing'))) {
      answer = `This item was flagged as ${context.classification || 'SUSPICIOUS'} with a risk score of ${context.riskScore || 0}/100 because of the following forensic indicators:\n` +
        (context.reasons && context.reasons.length > 0
          ? context.reasons.map((r, i) => `${i + 1}. ${r}`).join('\n')
          : 'Heuristic rules identified suspicious pattern anomalies.');
      suggestedAction = 'Do not input credentials or click embedded links.';
    } else if (query.includes('spf') || query.includes('dkim') || query.includes('dmarc')) {
      answer = `Email authentication (SPF, DKIM, DMARC) verifies whether sending servers have cryptographic authorization from domain owners. When an email fails DMARC/SPF, it indicates potential spoofing or unauthorized forwarding.`;
      suggestedAction = 'Verify sender domain identity via an out-of-band communication channel.';
    } else if (query.includes('what should i do') || query.includes('next steps') || query.includes('action')) {
      if ((context.riskScore || 0) >= 60 || context.classification === 'PHISHING') {
        answer = `High threat level detected. Recommended actions:\n1. Do NOT click any links or download attachments.\n2. Do NOT reply or provide sensitive information.\n3. Report this threat using the "Report Phishing" button.`;
        suggestedAction = 'Report and delete message or close the webpage immediately.';
      } else {
        answer = `The analysis score is low risk. Standard vigilance is recommended. Check that URL destinations match the expected official organization.`;
        suggestedAction = 'Safe to continue with standard caution.';
      }
    } else if (query.includes('difference') && query.includes('ml') && query.includes('llm')) {
      answer = `Traditional ML (TF-IDF + Logistic Regression) classifies known vocabulary and n-gram patterns fast with low latency. LLM Semantic Analysis evaluates deep intent, deceptive psychological pretexts, and novel zero-day evasion lures. PhishSense-X aggregates both layers for maximum robustness.`;
      suggestedAction = 'Review layer breakdown in the Forensic Details Drawer.';
    } else {
      answer = `PhishSense-X Forensic Assistant Report:\n- Inspected target: ${context.senderOrUrl || 'Active Item'}\n- Risk Score: ${context.riskScore || 0}/100 (${context.classification || 'SAFE'})\n- Forensics: ${context.reasons?.join(', ') || 'Clean evaluation'}`;
    }

    return {
      answer,
      groundedFacts: facts,
      suggestedAction,
      timestamp: new Date().toISOString(),
    };
  }
}

export class ThreatIntelService {
  private knownMaliciousDomains = new Set([
    'scam-malware-test.ru',
    'phishing-domain-example.tk',
    'micros0ft-portal.top',
    'paypal-security-check.xyz',
    'metamask-sync-protocol.top',
  ]);

  public lookup(req: ThreatLookupRequest): ThreatLookupResponse {
    const target = (req.target || '').toLowerCase().trim();
    const categories: string[] = [];
    const reasons: string[] = [];
    let riskScore = 0;
    let reputation: 'CLEAN' | 'SUSPICIOUS' | 'MALICIOUS' | 'UNKNOWN' = 'CLEAN';

    if (this.knownMaliciousDomains.has(target)) {
      reputation = 'MALICIOUS';
      riskScore = 95;
      categories.push('Credential Harvesting', 'Phishing Lure Host');
      reasons.push(`Target domain "${target}" matches confirmed threat intelligence blacklists.`);
    } else if (target.endsWith('.tk') || target.endsWith('.xyz') || target.endsWith('.top') || target.endsWith('.click')) {
      reputation = 'SUSPICIOUS';
      riskScore = 45;
      categories.push('High-Risk Top-Level Domain');
      reasons.push(`Domain extension is heavily correlated with disposable phishing campaigns.`);
    } else {
      categories.push('Unflagged / Legitimate Web Entity');
      reasons.push('No malicious reputation flags reported by threat telemetry feeds.');
    }

    return {
      target,
      reputation,
      categories,
      riskScore,
      reasons,
    };
  }
}

