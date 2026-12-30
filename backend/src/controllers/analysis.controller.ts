import { Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import { RiskScoringService } from '../services/risk-scoring.service.js';
import { AiAnalysisService } from '../services/ai-analysis.service.js';
import { UrlAnalysisService } from '../services/url-analysis.service.js';
import { MlAnalysisService } from '../services/ml-analysis.service.js';
import { AuthAnalysisService } from '../services/auth-analysis.service.js';
import { AttachmentAnalysisService } from '../services/attachment-analysis.service.js';
import { QrAnalysisService } from '../services/qr-analysis.service.js';
import { WebpageAnalysisService } from '../services/webpage-analysis.service.js';
import { AssistantService, ThreatIntelService } from '../services/assistant.service.js';
import { DatabaseService } from '../services/database.service.js';
import {
  ApiResponse,
  EmailAnalysisRequest,
  EmailAnalysisResponse,
  WebpageAnalysisRequest,
  WebpageAnalysisResponse,
  AssistantChatRequest,
  AssistantChatResponse,
  ThreatLookupRequest,
  ThreatLookupResponse,
} from '../types/index.js';
import crypto from 'crypto';
import path from 'path';
import fs from 'fs';

const riskScoringService = new RiskScoringService();
const aiAnalysisService = new AiAnalysisService();
const urlAnalysisService = new UrlAnalysisService();
const mlAnalysisService = new MlAnalysisService();
const authAnalysisService = new AuthAnalysisService();
const attachmentAnalysisService = new AttachmentAnalysisService();
const qrAnalysisService = new QrAnalysisService();
const webpageAnalysisService = new WebpageAnalysisService();
const assistantService = new AssistantService();
const threatIntelService = new ThreatIntelService();
const databaseService = new DatabaseService();

const EmailAnalysisSchema = z.object({
  sender: z.string().min(1, 'Sender email is required'),
  subject: z.string().default(''),
  body: z.string().default(''),
  links: z.array(z.object({ text: z.string(), href: z.string() })).default([]),
  attachments: z.array(
    z.object({
      filename: z.string(),
      mimeType: z.string().optional(),
      size: z.number().optional(),
      base64Content: z.string().optional(),
    })
  ).default([]),
  messageHash: z.string().optional(),
  authMetadata: z
    .object({
      spf: z.enum(['PASS', 'FAIL', 'SOFTFAIL', 'NONE', 'UNKNOWN']).optional(),
      dkim: z.enum(['PASS', 'FAIL', 'NONE', 'UNKNOWN']).optional(),
      dmarc: z.enum(['PASS', 'FAIL', 'NONE', 'UNKNOWN']).optional(),
    })
    .optional(),
});

export async function analyzeEmail(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const validated: EmailAnalysisRequest = EmailAnalysisSchema.parse(req.body);

    const messageHash =
      validated.messageHash ||
      crypto.createHash('sha256').update(`${validated.sender}_${validated.subject}`).digest('hex');

    // Layer 1: Deterministic rule engine
    const ruleResult = riskScoringService.evaluateRules(validated);
    const ruleLayer = riskScoringService.toLayerResult(ruleResult);

    // Layer 2: URL & Domain lexical analysis
    const urlResult = urlAnalysisService.analyzeLinks(validated.links);
    const urlLayer = urlAnalysisService.toLayerResult(urlResult);

    // Layer 3: Traditional ML statistical classifier
    const mlResult = await mlAnalysisService.predict(validated);
    const mlLayer = mlAnalysisService.toLayerResult(mlResult);

    // Layer 4: LLM semantic analysis
    const aiResult = await aiAnalysisService.analyze(validated);
    const aiLayer = aiAnalysisService.toLayerResult(aiResult);

    // Layer 5: Email authentication analysis (SPF / DKIM / DMARC)
    const authResult = authAnalysisService.analyze(validated);
    const authLayer = authAnalysisService.toLayerResult(authResult);

    // Layer 6: Attachment Security inspection
    const attachResult = attachmentAnalysisService.analyzeAttachments(validated.attachments);
    const attachLayer = attachmentAnalysisService.toLayerResult(attachResult);

    const layers = [ruleLayer, urlLayer, mlLayer, aiLayer, authLayer];
    if (validated.attachments && validated.attachments.length > 0) {
      layers.push(attachLayer);
    }

    const mlMeta = mlAnalysisService.getMetadata();
    const modelVersions = {
      rules: '1.0.0',
      llm: aiResult?.modelId || undefined,
      ml: mlMeta?.modelVersion || '1.0.0',
    };

    // Centralized evidence-based risk scoring & decision engine
    const hybridResult = riskScoringService.aggregateHybridLayers(layers, modelVersions);

    const isAiAnalyzed = aiLayer.status === 'SUCCESS';

    const responsePayload: EmailAnalysisResponse = {
      messageHash,
      classification: hybridResult.classification,
      riskScore: hybridResult.riskScore,
      confidence: hybridResult.confidence,
      severity: hybridResult.severity,
      reasons: hybridResult.reasons,
      recommendation: hybridResult.recommendation,
      timestamp: new Date().toISOString(),
      isAiAnalyzed,
      analysisStatus: hybridResult.analysisStatus,
      layerResults: hybridResult.layerResults,
      modelVersions: hybridResult.modelVersions,
      attachmentFindings: attachResult.findings,
    };

    // Persist to database/memory fallback
    const senderDomain = riskScoringService.extractDomain(validated.sender) || validated.sender;
    const recordId = await databaseService.saveAnalysis(responsePayload, senderDomain);
    responsePayload.id = recordId;

    const response: ApiResponse<EmailAnalysisResponse> = {
      success: true,
      data: responsePayload,
      timestamp: new Date().toISOString(),
    };

    res.status(200).json(response);
  } catch (error) {
    next(error);
  }
}

export async function analyzeAttachmentStandalone(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const schema = z.object({
      filename: z.string().min(1),
      mimeType: z.string().optional(),
      size: z.number().optional(),
      sizeBytes: z.number().optional(),
      base64Content: z.string().optional(),
    });
    const parsed = schema.parse(req.body);
    const output = attachmentAnalysisService.analyzeAttachments([
      {
        filename: parsed.filename,
        mimeType: parsed.mimeType,
        size: parsed.size ?? parsed.sizeBytes,
        base64Content: parsed.base64Content,
      },
    ]);
    res.status(200).json({
      success: true,
      data: output.findings[0] || {
        filename: parsed.filename,
        riskScore: 0,
        reasons: [],
        isSafe: true,
        extractedUrls: [],
      },
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

export async function analyzeQrStandalone(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const schema = z.object({
      source: z.string().default('image/attachment'),
      decodedContent: z.string().optional(),
      qrPayload: z.string().optional(),
    });
    const parsed = schema.parse(req.body);
    const content = parsed.decodedContent ?? parsed.qrPayload ?? '';
    const output = qrAnalysisService.analyzeQrPayload(parsed.source, content);
    res.status(200).json({
      success: true,
      data: output,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

// --- WebFrame Endpoints ---

export async function analyzeWebUrl(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const schema = z.object({ url: z.string().url('A valid URL is required') });
    const { url } = schema.parse(req.body);

    const parsedUrl = new URL(url);
    const hostname = parsedUrl.hostname;

    const result = await webpageAnalysisService.analyzeWebpage({
      url,
      hostname,
      pageTitle: hostname,
      visibleText: '',
      links: [],
      forms: [],
    });

    res.status(200).json({
      success: true,
      data: result,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

export async function analyzeWebPage(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const schema = z.object({
      url: z.string().url(),
      hostname: z.string().min(1).optional(),
      pageTitle: z.string().optional(),
      title: z.string().optional(),
      visibleText: z.string().optional(),
      links: z
        .array(
          z.union([
            z.object({ text: z.string(), href: z.string() }),
            z.string().transform((href) => ({ text: href, href })),
          ])
        )
        .default([]),
      forms: z
        .array(
          z.object({
            action: z.string().default(''),
            method: z.string().optional(),
            hasPasswordField: z.boolean().default(false),
            hasCreditCardField: z.boolean().optional(),
            inputTypes: z.array(z.string()).optional(),
            inputNames: z.array(z.string()).optional(),
          })
        )
        .default([]),
    });

    const parsed = schema.parse(req.body);
    const derivedHostname = parsed.hostname || new URL(parsed.url).hostname;
    const validated: WebpageAnalysisRequest = {
      url: parsed.url,
      hostname: derivedHostname,
      pageTitle: parsed.pageTitle ?? parsed.title,
      visibleText: parsed.visibleText,
      links: parsed.links,
      forms: parsed.forms.map((f) => ({
        action: f.action,
        method: f.method,
        hasPasswordField: f.hasPasswordField,
        hasCreditCardField: f.hasCreditCardField,
        inputTypes: f.inputTypes ?? f.inputNames ?? [],
      })),
    };
    const result: WebpageAnalysisResponse = await webpageAnalysisService.analyzeWebpage(validated);

    res.status(200).json({
      success: true,
      data: result,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

// --- AI Assistant Endpoint ---

export async function chatAssistant(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const schema = z.object({
      query: z.string().min(1, 'Query cannot be empty'),
      contextType: z.enum(['EMAIL', 'WEBPAGE', 'GENERAL']).default('GENERAL'),
      contextData: z
        .object({
          classification: z.string().optional(),
          riskScore: z.number().optional(),
          reasons: z.array(z.string()).optional(),
          senderOrUrl: z.string().optional(),
        })
        .optional(),
    });

    const validated: AssistantChatRequest = schema.parse(req.body);
    const reply: AssistantChatResponse = assistantService.generateAnswer(validated);

    res.status(200).json({
      success: true,
      data: reply,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

// --- Threat Intelligence Lookup Endpoint ---

export async function lookupThreat(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const schema = z.object({
      target: z.string().min(1, 'Target domain/URL is required'),
      type: z.enum(['DOMAIN', 'URL', 'IP']).default('DOMAIN'),
    });

    const validated: ThreatLookupRequest = schema.parse(req.body);
    const lookup: ThreatLookupResponse = threatIntelService.lookup(validated);

    res.status(200).json({
      success: true,
      data: lookup,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

export async function reportThreat(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const schema = z.object({
      messageHash: z.string(),
      target: z.enum(['GMAIL', 'PHISHSENSE', 'BOTH']).default('BOTH'),
      notes: z.string().optional(),
    });

    const { messageHash, target, notes } = schema.parse(req.body);
    await databaseService.saveReport(messageHash, target, notes);

    const response: ApiResponse<{ message: string }> = {
      success: true,
      data: { message: 'Threat report submitted successfully.' },
      timestamp: new Date().toISOString(),
    };

    res.status(200).json(response);
  } catch (error) {
    next(error);
  }
}

export async function markSafe(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const schema = z.object({ messageHash: z.string() });
    const { messageHash } = schema.parse(req.body);

    await databaseService.markSafe(messageHash);

    const response: ApiResponse<{ message: string }> = {
      success: true,
      data: { message: 'Email marked as safe.' },
      timestamp: new Date().toISOString(),
    };

    res.status(200).json(response);
  } catch (error) {
    next(error);
  }
}

export async function getStatistics(_req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const stats = await databaseService.getStatistics();
    res.status(200).json({
      success: true,
      data: stats,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

export async function getHistory(req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const limit = parseInt(req.query.limit as string) || 50;
    const history = await databaseService.getHistory(limit);
    res.status(200).json({
      success: true,
      data: history,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

export async function getModelStatus(_req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const mlMeta = mlAnalysisService.getMetadata();
    res.status(200).json({
      success: true,
      data: {
        rules: { version: '1.0.0', status: 'ACTIVE' },
        urlEngine: { version: '1.0.0', status: 'ACTIVE' },
        mlClassifier: {
          status: mlMeta ? 'ACTIVE' : 'UNAVAILABLE',
          metadata: mlMeta,
        },
        llm: {
          status: process.env.AI_API_KEY ? 'CONFIGURED' : 'UNCONFIGURED',
          provider: process.env.AI_PROVIDER || 'gemini',
          model: process.env.AI_MODEL || 'gemini-1.5-pro',
        },
      },
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}

export async function getEvaluationResults(_req: Request, res: Response, next: NextFunction): Promise<void> {
  try {
    const evalPath = path.resolve(process.cwd(), 'evaluation', 'results.json');
    const parentEvalPath = path.resolve(process.cwd(), '..', 'evaluation', 'results.json');
    let results: unknown = null;
    if (fs.existsSync(evalPath)) {
      results = JSON.parse(fs.readFileSync(evalPath, 'utf-8'));
    } else if (fs.existsSync(parentEvalPath)) {
      results = JSON.parse(fs.readFileSync(parentEvalPath, 'utf-8'));
    }

    if (!results) {
      res.status(200).json({
        success: true,
        data: {
          status: 'PENDING',
          message: 'Evaluation results not yet generated. Run python evaluation/run_eval.py',
        },
        timestamp: new Date().toISOString(),
      });
      return;
    }

    res.status(200).json({
      success: true,
      data: results,
      timestamp: new Date().toISOString(),
    });
  } catch (error) {
    next(error);
  }
}
