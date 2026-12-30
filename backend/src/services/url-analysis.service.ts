import { LayerResult } from '../types/index.js';

export interface UrlFinding {
  url: string;
  rule: string;
  evidence: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  confidence: number;
}

export interface UrlAnalysisOutput {
  score: number;
  findings: UrlFinding[];
  reasons: string[];
  urlCount: number;
  suspiciousCount: number;
}

// --- Static configuration --------------------------------------------------

const SUSPICIOUS_TLDS = new Set([
  '.xyz', '.top', '.work', '.info', '.tk', '.ml', '.ga', '.cf', '.gq',
  '.zip', '.mov', '.cc', '.ru', '.cn', '.pw', '.rest', '.click', '.loan',
  '.download', '.racing', '.win', '.bid', '.faith', '.review', '.date',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly', 'short.link',
  'buff.ly', 'ift.tt', 'dlvr.it', 'rebrand.ly', 'shorturl.at',
  'cutt.ly', 'rb.gy', 'tiny.cc', 'is.gd', 'v.gd', 'hyperurl.co',
]);

const PROTECTED_BRANDS = [
  'paypal', 'microsoft', 'google', 'apple', 'amazon', 'chase',
  'wellsfargo', 'bankofamerica', 'netflix', 'linkedin', 'facebook',
  'instagram', 'dropbox', 'docusign', 'stripe', 'github', 'twitter',
  'outlook', 'office365', 'onedrive', 'adobe', 'coinbase', 'binance',
];

// ---------------------------------------------------------------------------

export class UrlAnalysisService {
  /**
   * Analyzes a list of links from an email using offline lexical heuristics.
   * NEVER navigates to URLs or makes network requests to check destinations.
   * Clearly distinguishes heuristic findings from confirmed malicious reputation.
   */
  public analyzeLinks(
    links: Array<{ text: string; href: string }>
  ): UrlAnalysisOutput {
    const findings: UrlFinding[] = [];
    const reasons: string[] = [];
    let score = 0;

    if (!links || links.length === 0) {
      return { score: 0, findings: [], reasons: [], urlCount: 0, suspiciousCount: 0 };
    }

    const validLinks = links.filter(
      (l) => l.href && (l.href.startsWith('http://') || l.href.startsWith('https://'))
    );

    let anchorMismatchCount = 0;
    let ipLinkCount = 0;
    let suspiciousTldCount = 0;
    let shortenerCount = 0;
    let brandSpoofCount = 0;
    let encodedCount = 0;
    let punycodeCount = 0;
    let unusualPortCount = 0;
    let httpCount = 0;

    for (const link of validLinks) {
      const href = link.href.trim();
      const text = (link.text || '').trim();

      let parsedUrl: URL | null = null;
      try {
        parsedUrl = new URL(href);
      } catch {
        // Malformed URL — skip deep parsing but flag if text looks like a URL
        continue;
      }

      const hostname = parsedUrl.hostname.toLowerCase();
      const pathname = parsedUrl.pathname;
      const port = parsedUrl.port;
      const scheme = parsedUrl.protocol;

      // 1. HTTP (non-HTTPS) links
      if (scheme === 'http:') {
        httpCount++;
        findings.push({
          url: href,
          rule: 'HTTP_SCHEME',
          evidence: `Link uses unencrypted HTTP: ${hostname}`,
          severity: 'MEDIUM',
          confidence: 0.7,
        });
      }

      // 2. IP-address destination
      const ipv4Regex = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
      if (ipv4Regex.test(hostname)) {
        ipLinkCount++;
        findings.push({
          url: href,
          rule: 'IP_ADDRESS_HOST',
          evidence: `Link points directly to IP address ${hostname} instead of a registered domain`,
          severity: 'HIGH',
          confidence: 0.9,
        });
      }

      // 3. Punycode / IDN homoglyph domain
      if (hostname.startsWith('xn--') || hostname.includes('.xn--')) {
        punycodeCount++;
        findings.push({
          url: href,
          rule: 'PUNYCODE_IDN',
          evidence: `Link uses internationalized domain (Punycode): ${hostname}`,
          severity: 'HIGH',
          confidence: 0.8,
        });
      }

      // 4. Suspicious TLD
      const tld = this.extractTld(hostname);
      if (tld && SUSPICIOUS_TLDS.has(tld)) {
        suspiciousTldCount++;
        findings.push({
          url: href,
          rule: 'SUSPICIOUS_TLD',
          evidence: `Link uses high-risk domain extension (${tld}): ${hostname}`,
          severity: 'MEDIUM',
          confidence: 0.65,
        });
      }

      // 5. URL shortener
      const baseDomain = this.extractBaseDomain(hostname);
      if (URL_SHORTENERS.has(baseDomain) || URL_SHORTENERS.has(hostname)) {
        shortenerCount++;
        findings.push({
          url: href,
          rule: 'URL_SHORTENER',
          evidence: `Link uses URL shortening service (${hostname}) — real destination is hidden`,
          severity: 'MEDIUM',
          confidence: 0.75,
        });
      }

      // 6. Brand name in suspicious subdomain (e.g. paypal.fake-login.com)
      const brandHit = this.detectBrandSpoofingInUrl(hostname);
      if (brandHit) {
        brandSpoofCount++;
        findings.push({
          url: href,
          rule: 'BRAND_DOMAIN_SPOOF',
          evidence: brandHit,
          severity: 'CRITICAL',
          confidence: 0.85,
        });
      }

      // 7. Anchor text vs destination mismatch
      if (text.length > 4 && text.match(/https?:\/\/|www\./i)) {
        const textDomain = this.extractDomainFromText(text);
        if (textDomain && textDomain !== hostname && textDomain !== `www.${hostname}`) {
          anchorMismatchCount++;
          findings.push({
            url: href,
            rule: 'ANCHOR_TEXT_MISMATCH',
            evidence: `Displayed link text shows "${textDomain}" but actual destination is "${hostname}"`,
            severity: 'HIGH',
            confidence: 0.9,
          });
        }
      }

      // 8. Percent-encoded / obfuscated characters in URL path
      const encodedChars = pathname.match(/%[0-9a-fA-F]{2}/g);
      if (encodedChars && encodedChars.length > 3) {
        encodedCount++;
        findings.push({
          url: href,
          rule: 'EXCESSIVE_ENCODING',
          evidence: `URL path contains ${encodedChars.length} percent-encoded characters suggesting obfuscation`,
          severity: 'MEDIUM',
          confidence: 0.6,
        });
      }

      // 9. Unusual port
      if (port && !['80', '443', '8080', '8443', ''].includes(port)) {
        unusualPortCount++;
        findings.push({
          url: href,
          rule: 'UNUSUAL_PORT',
          evidence: `Link uses unusual port ${port} on ${hostname}`,
          severity: 'MEDIUM',
          confidence: 0.65,
        });
      }
    }

    // --- Score aggregation ---
    const suspiciousCount =
      anchorMismatchCount +
      ipLinkCount +
      brandSpoofCount +
      punycodeCount;

    if (brandSpoofCount > 0) {
      score += 45;
      reasons.push(
        `[URL] ${brandSpoofCount} link(s) use brand name spoofing in domain (HEURISTIC).`
      );
    }

    if (anchorMismatchCount > 0) {
      score += 35;
      reasons.push(
        `[URL] ${anchorMismatchCount} link(s) display a different domain in anchor text than the actual destination (HEURISTIC).`
      );
    }

    if (ipLinkCount > 0) {
      score += 30;
      reasons.push(
        `[URL] ${ipLinkCount} link(s) point directly to a raw IP address instead of a domain name (HEURISTIC).`
      );
    }

    if (punycodeCount > 0) {
      score += 25;
      reasons.push(
        `[URL] ${punycodeCount} link(s) use internationalized/Punycode domain names — possible homoglyph attack (HEURISTIC).`
      );
    }

    if (shortenerCount > 0) {
      score += 15;
      reasons.push(
        `[URL] ${shortenerCount} link(s) use URL shortening services that obscure the true destination (HEURISTIC).`
      );
    }

    if (suspiciousTldCount > 0) {
      score += 15;
      reasons.push(
        `[URL] ${suspiciousTldCount} link(s) use high-risk top-level domains (HEURISTIC).`
      );
    }

    if (encodedCount > 0) {
      score += 10;
      reasons.push(
        `[URL] ${encodedCount} link(s) contain excessive percent-encoded characters suggesting obfuscation (HEURISTIC).`
      );
    }

    if (unusualPortCount > 0) {
      score += 10;
      reasons.push(`[URL] ${unusualPortCount} link(s) use unusual non-standard ports (HEURISTIC).`);
    }

    if (httpCount > 0) {
      score += 10;
      reasons.push(`[URL] ${httpCount} link(s) use unencrypted HTTP instead of HTTPS (HEURISTIC).`);
    }

    return {
      score: Math.min(100, Math.max(0, score)),
      findings,
      reasons,
      urlCount: validLinks.length,
      suspiciousCount,
    };
  }

  /**
   * Produces a LayerResult for integration with the hybrid scoring engine.
   */
  public toLayerResult(output: UrlAnalysisOutput): LayerResult {
    return {
      layerName: 'URL_ANALYSIS',
      status: 'SUCCESS',
      score: output.score,
      weight: 0.2,
      reasons: output.reasons,
    };
  }

  // --- Private helpers -------------------------------------------------------

  private extractTld(hostname: string): string | null {
    const parts = hostname.split('.');
    if (parts.length < 2) return null;
    return '.' + parts[parts.length - 1];
  }

  private extractBaseDomain(hostname: string): string {
    const parts = hostname.split('.');
    if (parts.length >= 2) {
      return parts.slice(-2).join('.');
    }
    return hostname;
  }

  private extractDomainFromText(text: string): string | null {
    try {
      if (text.match(/https?:\/\//)) {
        return new URL(text).hostname.toLowerCase().replace(/^www\./, '');
      }
      if (text.match(/^www\./)) {
        return text.replace(/^www\./, '').split('/')[0].toLowerCase();
      }
    } catch {
      return null;
    }
    return null;
  }

  private detectBrandSpoofingInUrl(hostname: string): string | null {
    // Strip www prefix
    const clean = hostname.replace(/^www\./, '');
    const parts = clean.split('.');
    const baseDomain = parts.slice(-2).join('.');
    const subdomainPath = parts.slice(0, -2).join('.');

    for (const brand of PROTECTED_BRANDS) {
      // Check if brand appears in subdomain/path but NOT in the registered base domain
      // e.g. paypal.fake-login.com — brand is in subdomain, not in TLD+1
      if (
        subdomainPath.includes(brand) &&
        !baseDomain.startsWith(brand + '.') &&
        !baseDomain.startsWith(brand + '-')
      ) {
        return `Link domain "${hostname}" places brand name "${brand}" in subdomain while the actual registered domain is "${baseDomain}" — possible phishing domain`;
      }

      // Check if brand name with hyphen appears in base domain (paypal-secure.com)
      if (
        baseDomain !== `${brand}.com` &&
        baseDomain !== `${brand}.org` &&
        baseDomain !== `${brand}.net` &&
        (baseDomain.includes(`${brand}-`) || baseDomain.includes(`-${brand}`)) &&
        (baseDomain.includes('secure') ||
          baseDomain.includes('login') ||
          baseDomain.includes('verify') ||
          baseDomain.includes('account') ||
          baseDomain.includes('update') ||
          baseDomain.includes('support'))
      ) {
        return `Link domain "${hostname}" uses brand "${brand}" combined with security keywords — possible phishing domain`;
      }
    }

    return null;
  }
}
