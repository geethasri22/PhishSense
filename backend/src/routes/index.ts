import { Router } from 'express';
import healthRoutes from './health.routes.js';
import {
  analyzeEmail,
  analyzeAttachmentStandalone,
  analyzeQrStandalone,
  analyzeWebUrl,
  analyzeWebPage,
  chatAssistant,
  lookupThreat,
  reportThreat,
  markSafe,
  getStatistics,
  getHistory,
  getModelStatus,
  getEvaluationResults,
} from '../controllers/analysis.controller.js';
import {
  getTrustedSenders,
  addTrustedSender,
  deleteTrustedSender,
  getBlockedSenders,
  addBlockedSender,
  deleteBlockedSender,
} from '../controllers/senders.controller.js';

const router = Router();

router.use('/health', healthRoutes);

// Email Analysis & User Feedback Routes
router.post('/analyze-email', analyzeEmail);
router.post('/analyze', analyzeEmail); // Alias for standard analyze endpoint
router.post('/report', reportThreat);
router.post('/mark-safe', markSafe);
router.get('/statistics', getStatistics);
router.get('/history', getHistory);
router.get('/models/status', getModelStatus);
router.get('/evaluation/results', getEvaluationResults);

// Advanced Security Scanners & WebFrame Endpoints
router.post('/analyze/attachment', analyzeAttachmentStandalone);
router.post('/analyze/qr', analyzeQrStandalone);
router.post('/web/analyze-url', analyzeWebUrl);
router.post('/web/analyze-page', analyzeWebPage);

// AI Assistant & Threat Intelligence Endpoints
router.post('/assistant/chat', chatAssistant);
router.post('/threat-intelligence/lookup', lookupThreat);

// Whitelist / Blacklist Senders Routes
router.get('/senders/trusted', getTrustedSenders);
router.post('/senders/trusted', addTrustedSender);
router.delete('/senders/trusted', deleteTrustedSender);

router.get('/senders/blocked', getBlockedSenders);
router.post('/senders/blocked', addBlockedSender);
router.delete('/senders/blocked', deleteBlockedSender);

export default router;
