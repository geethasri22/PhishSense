import { runLocalSecurityAnalysis } from '../src/content/analyzers/localEngine';
import { EmailData } from '../src/types';

describe('Extension Local Security Engine', () => {
  it('should identify legitimate standard communications as SAFE', () => {
    const email: EmailData = {
      sender: 'noreply@github.com',
      senderName: 'GitHub Support',
      subject: 'Security Advisory Published',
      body: 'A security advisory was published for your repository.',
      links: [{ text: 'View Advisory', href: 'https://github.com/security/advisories' }],
      attachments: [],
    };

    const result = runLocalSecurityAnalysis(email, 'test_hash_001');
    expect(result.classification).toBe('SAFE');
    expect(result.riskScore).toBeLessThan(20);
    expect(result.isAiAnalyzed).toBe(false);
  });

  it('should flag typosquatted lookalike domains', () => {
    const email: EmailData = {
      sender: 'security@paypaI.com',
      senderName: 'PayPal Security',
      subject: 'Account Notice',
      body: 'Please verify your profile.',
      links: [],
      attachments: [],
    };

    const result = runLocalSecurityAnalysis(email, 'test_hash_002');
    expect(result.riskScore).toBeGreaterThanOrEqual(40);
    expect(result.classification).not.toBe('SAFE');
  });

  it('should detect suspicious TLDs and dangerous double extension attachments', () => {
    const email: EmailData = {
      sender: 'invoice@company-finance.xyz',
      subject: 'OVERDUE INVOICE',
      body: 'Please download and review the attached invoice urgently.',
      links: [{ text: 'Login', href: 'http://192.168.1.100/login' }],
      attachments: [{ filename: 'Invoice_OCT2026.pdf.exe' }],
    };

    const result = runLocalSecurityAnalysis(email, 'test_hash_003');
    expect(result.riskScore).toBeGreaterThanOrEqual(80);
    expect(result.classification).toBe('PHISHING');
  });
});

