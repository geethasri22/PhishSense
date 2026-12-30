import { spawn } from 'child_process';
import path from 'path';
import fs from 'fs';
import { LayerResult, EmailAnalysisRequest } from '../types/index.js';

export interface MlAnalysisOutput {
  status: 'SUCCESS' | 'UNAVAILABLE' | 'ERROR';
  prediction: 'PHISHING' | 'SAFE' | 'UNKNOWN';
  score: number;
  confidence: number;
  probabilityPhishing: number;
  topMatchedFeatures: string[];
  modelVersion: string;
  reasons: string[];
  error?: string;
}

export interface MlModelMetadata {
  modelName: string;
  modelVersion: string;
  trainedAt: string;
  algorithm: string;
  trainingSamplesCount: number;
  vocabularySize: number;
  inSampleAccuracy: number;
  inSampleF1: number;
  topPhishingIndicators: string[];
}

export class MlAnalysisService {
  private scriptPath: string;
  private metadataPath: string;

  constructor() {
    const workspaceRoot = path.resolve(process.cwd(), '..');
    const directPath = path.resolve(process.cwd(), 'ai-engine', 'predict.py');
    const parentPath = path.resolve(workspaceRoot, 'ai-engine', 'predict.py');

    if (fs.existsSync(directPath)) {
      this.scriptPath = directPath;
      this.metadataPath = path.resolve(process.cwd(), 'ai-engine', 'models', 'metadata.json');
    } else {
      this.scriptPath = parentPath;
      this.metadataPath = path.resolve(workspaceRoot, 'ai-engine', 'models', 'metadata.json');
    }
  }

  public async predict(email: EmailAnalysisRequest): Promise<MlAnalysisOutput> {
    if (!fs.existsSync(this.scriptPath)) {
      return {
        status: 'UNAVAILABLE',
        prediction: 'UNKNOWN',
        score: 0,
        confidence: 0,
        probabilityPhishing: 0,
        topMatchedFeatures: [],
        modelVersion: 'none',
        reasons: ['ML engine predictor script not found on disk.'],
        error: `File not found: ${this.scriptPath}`,
      };
    }

    const safeSubject = (email.subject || '').slice(0, 500);
    const safeBody = (email.body || '').slice(0, 2500);
    const safeSender = (email.sender || '').slice(0, 255);
    const safeLinks = (email.links || []).slice(0, 10).map((l) => ({
      text: (l.text || '').slice(0, 100),
      href: (l.href || '').slice(0, 255),
    }));

    const payload = JSON.stringify({
      subject: safeSubject,
      body: safeBody,
      sender: safeSender,
      links: safeLinks,
    });

    return new Promise<MlAnalysisOutput>((resolve) => {
      let stdoutData = '';
      let stderrData = '';
      let isSettled = false;

      const pythonCmd = process.platform === 'win32' ? 'python' : 'python3';
      const child = spawn(pythonCmd, [this.scriptPath, payload], {
        cwd: path.dirname(this.scriptPath),
        stdio: ['ignore', 'pipe', 'pipe'],
      });

      const timeout = setTimeout(() => {
        if (!isSettled) {
          isSettled = true;
          try {
            child.kill();
          } catch {
            // Process may have already exited before timeout cleanup
          }
          resolve({
            status: 'UNAVAILABLE',
            prediction: 'UNKNOWN',
            score: 0,
            confidence: 0,
            probabilityPhishing: 0,
            topMatchedFeatures: [],
            modelVersion: 'none',
            reasons: ['ML inference timed out.'],
            error: 'Inference timeout',
          });
        }
      }, 2500);

      child.stdout.on('data', (chunk) => {
        stdoutData += chunk.toString();
      });

      child.stderr.on('data', (chunk) => {
        stderrData += chunk.toString();
      });

      child.on('error', (err) => {
        if (!isSettled) {
          isSettled = true;
          clearTimeout(timeout);
          resolve({
            status: 'UNAVAILABLE',
            prediction: 'UNKNOWN',
            score: 0,
            confidence: 0,
            probabilityPhishing: 0,
            topMatchedFeatures: [],
            modelVersion: 'none',
            reasons: [`Python process error: ${err.message}`],
            error: err.message,
          });
        }
      });

      child.on('close', (code) => {
        if (isSettled) return;
        isSettled = true;
        clearTimeout(timeout);

        if (code !== 0 && !stdoutData.trim()) {
          resolve({
            status: 'ERROR',
            prediction: 'UNKNOWN',
            score: 0,
            confidence: 0,
            probabilityPhishing: 0,
            topMatchedFeatures: [],
            modelVersion: 'none',
            reasons: [`ML process exited with code ${code}`],
            error: stderrData || `Exit code ${code}`,
          });
          return;
        }

        try {
          const parsed = JSON.parse(stdoutData.trim());
          if (parsed.status === 'SUCCESS') {
            const reasons: string[] = [];
            if (parsed.prediction === 'PHISHING') {
              reasons.push(
                `[ML] Statistical classifier detected phishing linguistic patterns (Score: ${parsed.score}/100, Conf: ${Math.round(parsed.confidence * 100)}%).`
              );
              if (parsed.topMatchedFeatures && parsed.topMatchedFeatures.length > 0) {
                reasons.push(
                  `[ML] Predictive n-gram indicators matched: ${parsed.topMatchedFeatures.join(', ')}`
                );
              }
            }
            resolve({
              status: 'SUCCESS',
              prediction: parsed.prediction,
              score: parsed.score,
              confidence: parsed.confidence,
              probabilityPhishing: parsed.probabilityPhishing,
              topMatchedFeatures: parsed.topMatchedFeatures || [],
              modelVersion: parsed.modelVersion || '1.0.0',
              reasons,
            });
          } else {
            resolve({
              status: parsed.status === 'UNAVAILABLE' ? 'UNAVAILABLE' : 'ERROR',
              prediction: 'UNKNOWN',
              score: 0,
              confidence: 0,
              probabilityPhishing: 0,
              topMatchedFeatures: [],
              modelVersion: 'none',
              reasons: [parsed.error || 'ML model unavailable'],
              error: parsed.error,
            });
          }
        } catch {
          resolve({
            status: 'ERROR',
            prediction: 'UNKNOWN',
            score: 0,
            confidence: 0,
            probabilityPhishing: 0,
            topMatchedFeatures: [],
            modelVersion: 'none',
            reasons: ['Failed to parse ML output JSON.'],
            error: stdoutData,
          });
        }
      });
    });
  }

  public toLayerResult(output: MlAnalysisOutput): LayerResult {
    if (output.status !== 'SUCCESS') {
      return {
        layerName: 'TRADITIONAL_ML',
        status: output.status,
        score: 0,
        weight: 0.2,
        reasons: output.reasons,
        error: output.error,
      };
    }

    return {
      layerName: 'TRADITIONAL_ML',
      status: 'SUCCESS',
      score: output.score,
      weight: 0.2,
      reasons: output.reasons,
    };
  }

  public getMetadata(): MlModelMetadata | null {
    try {
      if (fs.existsSync(this.metadataPath)) {
        const raw = fs.readFileSync(this.metadataPath, 'utf-8');
        const data = JSON.parse(raw);
        return {
          modelName: data.model_name || 'PhishSense-TFIDF-LogReg-v1',
          modelVersion: data.model_version || '1.0.0',
          trainedAt: data.trained_at || '',
          algorithm: data.algorithm || '',
          trainingSamplesCount: data.training_samples_count || 0,
          vocabularySize: data.vocabulary_size || 0,
          inSampleAccuracy: data.in_sample_accuracy || 0,
          inSampleF1: data.in_sample_f1 || 0,
          topPhishingIndicators: data.top_phishing_indicators || [],
        };
      }
    } catch (err) {
      console.warn('[PhishSense ML] Could not read metadata.json:', (err as Error).message);
    }
    return null;
  }
}
