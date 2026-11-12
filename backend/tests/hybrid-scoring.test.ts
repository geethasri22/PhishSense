import { RiskScoringService } from '../src/services/risk-scoring.service';
import { LayerResult } from '../src/types';

describe('RiskScoringService Hybrid Aggregation', () => {
  let scoringService: RiskScoringService;

  beforeEach(() => {
    scoringService = new RiskScoringService();
  });

  it('should correctly aggregate active layers and handle missing layers as PARTIAL', () => {
    const layers: LayerResult[] = [
      { layerName: 'LOCAL_RULES', status: 'SUCCESS', score: 10, weight: 0.15, reasons: ['No rule flags'] },
      { layerName: 'URL_ANALYSIS', status: 'SUCCESS', score: 0, weight: 0.25, reasons: [] },
      { layerName: 'TRADITIONAL_ML', status: 'SUCCESS', score: 15, weight: 0.20, reasons: [] },
      { layerName: 'LLM_SEMANTIC', status: 'UNAVAILABLE', score: 0, weight: 0.30, reasons: [], error: 'Key missing' },
      { layerName: 'EMAIL_AUTHENTICATION', status: 'UNAVAILABLE', score: 0, weight: 0.10, reasons: [] },
    ];

    const result = scoringService.aggregateHybridLayers(layers, { rules: '1.0.0', ml: '1.0.0' });
    expect(result.classification).toBe('SAFE');
    expect(result.analysisStatus).toBe('PARTIAL');
    expect(result.riskScore).toBeLessThan(20);
    expect(result.layerResults.length).toBe(5);
  });

  it('should enforce critical threat override when confirmed phishing is identified', () => {
    const layers: LayerResult[] = [
      { layerName: 'LOCAL_RULES', status: 'SUCCESS', score: 20, weight: 0.15, reasons: [] },
      { layerName: 'URL_ANALYSIS', status: 'SUCCESS', score: 90, weight: 0.25, reasons: ['Brand spoofing detected'] },
      { layerName: 'TRADITIONAL_ML', status: 'SUCCESS', score: 30, weight: 0.20, reasons: [] },
      { layerName: 'LLM_SEMANTIC', status: 'SUCCESS', score: 85, weight: 0.30, reasons: ['Social engineering lure'] },
      { layerName: 'EMAIL_AUTHENTICATION', status: 'UNAVAILABLE', score: 0, weight: 0.10, reasons: [] },
    ];

    const result = scoringService.aggregateHybridLayers(layers, { rules: '1.0.0', ml: '1.0.0', llm: 'gemini-1.5-pro' });
    expect(result.classification).toBe('PHISHING');
    expect(result.riskScore).toBeGreaterThanOrEqual(80);
    expect(result.severity).toBe('CRITICAL');
  });

  it('should mark analysis as DEGRADED when an active layer experiences an error', () => {
    const layers: LayerResult[] = [
      { layerName: 'LOCAL_RULES', status: 'SUCCESS', score: 10, weight: 0.15, reasons: [] },
      { layerName: 'URL_ANALYSIS', status: 'ERROR', score: 0, weight: 0.25, reasons: [], error: 'DNS timeout' },
      { layerName: 'TRADITIONAL_ML', status: 'SUCCESS', score: 10, weight: 0.20, reasons: [] },
    ];

    const result = scoringService.aggregateHybridLayers(layers, { rules: '1.0.0' });
    expect(result.analysisStatus).toBe('DEGRADED');
  });
});

