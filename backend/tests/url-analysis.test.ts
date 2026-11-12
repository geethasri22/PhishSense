import { UrlAnalysisService } from '../src/services/url-analysis.service';

describe('UrlAnalysisService', () => {
  let urlService: UrlAnalysisService;

  beforeEach(() => {
    urlService = new UrlAnalysisService();
  });

  it('should return score 0 for empty or clean legitimate links', () => {
    const result = urlService.analyzeLinks([
      { text: 'Google Support', href: 'https://support.google.com/mail' },
      { text: 'GitHub Dashboard', href: 'https://github.com/dashboard' },
    ]);
    expect(result.score).toBe(0);
    expect(result.suspiciousCount).toBe(0);
    expect(result.findings.length).toBe(0);
  });

  it('should detect raw IP address destinations', () => {
    const result = urlService.analyzeLinks([
      { text: 'Click Here', href: 'http://192.168.1.50/login.html' },
    ]);
    expect(result.score).toBeGreaterThanOrEqual(30);
    expect(result.findings.some((f) => f.rule === 'IP_ADDRESS_HOST')).toBe(true);
  });

  it('should detect anchor text mismatch with misleading domain', () => {
    const result = urlService.analyzeLinks([
      { text: 'https://paypal.com/verify', href: 'https://fake-login-harvest.xyz/account' },
    ]);
    expect(result.score).toBeGreaterThanOrEqual(35);
    expect(result.findings.some((f) => f.rule === 'ANCHOR_TEXT_MISMATCH')).toBe(true);
  });

  it('should detect brand spoofing in subdomains', () => {
    const result = urlService.analyzeLinks([
      { text: 'Review Account', href: 'https://paypal.customer-portal-secure.info/update' },
    ]);
    expect(result.score).toBeGreaterThanOrEqual(45);
    expect(result.findings.some((f) => f.rule === 'BRAND_DOMAIN_SPOOF')).toBe(true);
  });

  it('should detect punycode internationalized domain homoglyphs', () => {
    const result = urlService.analyzeLinks([
      { text: 'Visit Apple', href: 'https://xn--pple-43d.com/store' },
    ]);
    expect(result.score).toBeGreaterThanOrEqual(25);
    expect(result.findings.some((f) => f.rule === 'PUNYCODE_IDN')).toBe(true);
  });
});

