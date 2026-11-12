import { AuthAnalysisService } from '../src/services/auth-analysis.service';

describe('AuthAnalysisService', () => {
  let authService: AuthAnalysisService;

  beforeEach(() => {
    authService = new AuthAnalysisService();
  });

  it('should return UNAVAILABLE when authentication metadata is missing', () => {
    const result = authService.analyze({
      sender: 'test@example.com',
      subject: 'Hello',
      body: 'World',
      links: [],
      attachments: [],
    });
    expect(result.status).toBe('UNAVAILABLE');
    expect(result.score).toBe(0);
    const layer = authService.toLayerResult(result);
    expect(layer.status).toBe('UNAVAILABLE');
  });

  it('should return SUCCESS with clean score when SPF, DKIM, and DMARC pass', () => {
    const result = authService.analyze({
      sender: 'service@company.com',
      subject: 'Hello',
      body: 'World',
      links: [],
      attachments: [],
      authMetadata: {
        spf: 'PASS',
        dkim: 'PASS',
        dmarc: 'PASS',
      },
    });
    expect(result.status).toBe('SUCCESS');
    expect(result.score).toBe(0);
    expect(result.reasons.some((r) => r.includes('DMARC verification passed'))).toBe(true);
  });

  it('should flag DMARC and SPF failures', () => {
    const result = authService.analyze({
      sender: 'security@bank.com',
      subject: 'Alert',
      body: 'Urgent',
      links: [],
      attachments: [],
      authMetadata: {
        spf: 'FAIL',
        dkim: 'FAIL',
        dmarc: 'FAIL',
      },
    });
    expect(result.status).toBe('SUCCESS');
    expect(result.score).toBeGreaterThanOrEqual(65);
    expect(result.reasons.some((r) => r.includes('DMARC verification failed'))).toBe(true);
    expect(result.reasons.some((r) => r.includes('SPF verification failed'))).toBe(true);
  });
});

