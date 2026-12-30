import { createApp } from '../src/app';
import { pool } from '../src/database/db';
import http from 'http';

describe('WebFrame, Assistant, and Security Scanners Endpoints', () => {
  let server: http.Server;
  let baseUrl: string;

  beforeAll((done) => {
    const app = createApp();
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (addr && typeof addr !== 'string') {
        baseUrl = `http://127.0.0.1:${addr.port}`;
      }
      done();
    });
  });

  afterAll(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await pool.end().catch(() => undefined);
  });

  it('should analyze a web URL correctly via POST /api/web/analyze-url', async () => {
    const res = await fetch(`${baseUrl}/api/web/analyze-url`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'http://192.168.1.1/login-verify-account' }),
    });

    const json = (await res.json()) as any;
    expect(res.status).toBe(200);
    expect(json.success).toBe(true);
    expect(json.data).toBeDefined();
    expect(Array.isArray(json.data.layerResults)).toBe(true);
    expect(json.data.layerResults.some((l: any) => l.layerName === 'URL_ANALYSIS')).toBe(true);
    expect(json.data.riskScore).toBeGreaterThanOrEqual(40);
    expect(json.data.classification).toBeDefined();
  });

  it('should analyze a webpage DOM structure via POST /api/web/analyze-page', async () => {
    const res = await fetch(`${baseUrl}/api/web/analyze-page`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        url: 'https://security-verify-bank.com/login',
        hostname: 'security-verify-bank.com',
        pageTitle: 'PayPal Secure Account Verification',
        links: [{ text: 'Track', href: 'https://evil-site.com/track' }],
        forms: [
          {
            action: 'http://insecure-collector.com/steal',
            method: 'POST',
            hasPasswordField: true,
            inputTypes: ['email', 'password'],
          },
        ],
      }),
    });

    const json = (await res.json()) as any;
    expect(res.status).toBe(200);
    expect(json.success).toBe(true);
    expect(json.data.riskScore).toBeGreaterThanOrEqual(50);
    expect(json.data.reasons.length).toBeGreaterThan(0);
    expect(json.data.classification).toMatch(/SUSPICIOUS|HIGH_RISK|PHISHING/);
  });

  it('should inspect attachments statically via POST /api/analyze/attachment', async () => {
    const res = await fetch(`${baseUrl}/api/analyze/attachment`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        filename: 'invoice_urgent.pdf.exe',
        mimeType: 'application/x-msdownload',
        size: 1048576,
      }),
    });

    const json = (await res.json()) as any;
    expect(res.status).toBe(200);
    expect(json.success).toBe(true);
    expect(json.data.isSafe).toBe(false);
    expect(json.data.riskScore).toBeGreaterThanOrEqual(70);
  });

  it('should inspect QR code content via POST /api/analyze/qr', async () => {
    const res = await fetch(`${baseUrl}/api/analyze/qr`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        source: 'email-image',
        decodedContent: 'https://bit.ly/secure-login-39281',
      }),
    });

    const json = (await res.json()) as any;
    expect(res.status).toBe(200);
    expect(json.success).toBe(true);
    expect(json.data.hasQr).toBe(true);
    expect(json.data.decodedUrl).toBe('https://bit.ly/secure-login-39281');
    expect(json.data.score).toBeGreaterThanOrEqual(35);
  });

  it('should perform threat intelligence lookups via POST /api/threat-intelligence/lookup', async () => {
    const res = await fetch(`${baseUrl}/api/threat-intelligence/lookup`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        target: 'phishing-domain-example.tk',
        type: 'DOMAIN',
      }),
    });

    const json = (await res.json()) as any;
    expect(res.status).toBe(200);
    expect(json.success).toBe(true);
    expect(json.data.reputation).toBe('MALICIOUS');
    expect(json.data.riskScore).toBeGreaterThanOrEqual(90);
    expect(json.data.categories).toContain('Phishing Lure Host');
  });

  it('should converse with the AI security assistant via POST /api/assistant/chat', async () => {
    const res = await fetch(`${baseUrl}/api/assistant/chat`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        query: 'Why was this email flagged as suspicious?',
        contextType: 'WEBPAGE',
        contextData: {
          senderOrUrl: 'http://192.168.1.1/login',
          classification: 'HIGH_RISK',
          riskScore: 75,
          reasons: ['IP hostname', 'Password field on HTTP target'],
        },
      }),
    });

    const json = (await res.json()) as any;
    expect(res.status).toBe(200);
    expect(json.success).toBe(true);
    expect(json.data.answer).toBeDefined();
    expect(typeof json.data.answer).toBe('string');
    expect(Array.isArray(json.data.groundedFacts)).toBe(true);
  });
});
