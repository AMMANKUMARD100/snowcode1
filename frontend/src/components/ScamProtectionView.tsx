import React, { useEffect, useState } from 'react';
import {
  ShieldAlert,
  MessageSquareWarning,
  PhoneCall,
  MonitorUp,
  GraduationCap,
  CheckCircle2,
  AlertTriangle,
  Cpu,
  History,
  Loader2,
} from 'lucide-react';
import { api } from '../api';

type ScanChannel = 'sms' | 'whatsapp' | 'payment_request' | 'other';

interface AnalyzeResult {
  classification: 'SCAM' | 'LEGITIMATE' | 'UNCERTAIN';
  raw_model_label: 'SCAM' | 'LEGITIMATE';
  scam_probability: number;
  scam_probability_percent: number;
  legitimate_probability: number;
  confidence_score: number;
  confidence_percent: number;
  probability_calibration_note: string;
  decision_threshold: number;
  risk_level: 'Low' | 'Medium' | 'High' | 'Critical';
  suspicious_phrases: string[];
  contextual_rule_matches: {
    category: string;
    label: string;
    severity: string;
    matched_phrases: string[];
    explanation: string;
  }[];
  explanation: string;
  recommended_action: string;
  redacted_preview: string;
  threat_indicators_emitted: string[];
  auto_block_payment: boolean;
  model_name: string;
  framework: string;
  token_count: number;
  inference_latency_ms: number;
  privacy_note: string;
}

function renderHighlightedText(text: string, phrases: string[]) {
  if (!phrases.length) return text;
  const escaped = phrases
    .filter(Boolean)
    .sort((a, b) => b.length - a.length)
    .map((p) => p.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  if (!escaped.length) return text;
  const regex = new RegExp(`(${escaped.join('|')})`, 'gi');
  const parts = text.split(regex);
  const lowerSet = new Set(phrases.map((p) => p.toLowerCase()));
  return parts.map((part, idx) =>
    lowerSet.has(part.toLowerCase()) ? (
      <mark
        key={idx}
        style={{
          background: '#fee2e2',
          color: '#991b1b',
          padding: '1px 4px',
          borderRadius: 4,
          fontWeight: 600,
        }}
      >
        {part}
      </mark>
    ) : (
      <React.Fragment key={idx}>{part}</React.Fragment>
    )
  );
}

export const ScamProtectionView: React.FC = () => {
  const [message, setMessage] = useState('');
  const [channel, setChannel] = useState<ScanChannel>('sms');
  const [scanning, setScanning] = useState(false);
  const [scanError, setScanError] = useState<string | null>(null);
  const [scanResult, setScanResult] = useState<AnalyzeResult | null>(null);

  const [modelHealth, setModelHealth] = useState<{
    status: string;
    model_loaded: boolean;
    model_name: string;
    framework: string;
    decision_threshold: number;
    load_error?: string | null;
  } | null>(null);

  const [history, setHistory] = useState<
    {
      id: string;
      scam_probability: number;
      risk_classification: string;
      detected_categories: string[];
      created_at: string;
    }[]
  >([]);

  const [onCall, setOnCall] = useState(false);
  const [screenShare, setScreenShare] = useState(false);
  const [unexpectedOtp, setUnexpectedOtp] = useState(false);
  const [riskBoost, setRiskBoost] = useState(0);
  const [warnings, setWarnings] = useState<string[]>([]);
  const [limitations, setLimitations] = useState('');

  const [scenarios, setScenarios] = useState<
    { id: string; sender: string; channel: string; message: string }[]
  >([]);
  const [currentIdx, setCurrentIdx] = useState(0);
  const [trainingScore, setTrainingScore] = useState(0);
  const [trainingCount, setTrainingCount] = useState(0);
  const [feedback, setFeedback] = useState<{
    correct: boolean;
    expected_indicators: string[];
    explanation: string;
  } | null>(null);

  const loadSignalsAndHistory = async () => {
    try {
      const [s, h] = await Promise.all([api.getThreatSignals(), api.getScamScanHistory()]);
      setOnCall(s.on_active_call);
      setScreenShare(s.screen_sharing_active);
      setUnexpectedOtp(s.unexpected_otp_alert);
      setRiskBoost(s.active_risk_boost);
      setWarnings(s.warnings);
      setLimitations(s.platform_limitations);
      setHistory(h);
    } catch {
      // handled silently
    }
  };

  useEffect(() => {
    loadSignalsAndHistory();
    api
      .getScamModelHealth()
      .then((res) => setModelHealth(res))
      .catch(() => {});
    api
      .getTrainingScenarios()
      .then((list) => setScenarios(list))
      .catch(() => {});
  }, []);

  const handleScan = async (e: React.FormEvent) => {
    e.preventDefault();
    setScanError(null);
    setScanning(true);
    try {
      const res = await api.analyzeScamMessage({ message, channel });
      setScanResult(res);
      await loadSignalsAndHistory();
      api
        .getScamModelHealth()
        .then((h) => setModelHealth(h))
        .catch(() => {});
    } catch (err: unknown) {
      setScanError(err instanceof Error ? err.message : 'Failed to analyse message');
    } finally {
      setScanning(false);
    }
  };

  const toggleSignal = async (
    key: 'on_active_call' | 'screen_sharing_active' | 'unexpected_otp_alert',
    val: boolean
  ) => {
    const res = await api.updateThreatSignals({ [key]: val, source: 'web_manual_toggle' });
    setOnCall(res.on_active_call);
    setScreenShare(res.screen_sharing_active);
    setUnexpectedOtp(res.unexpected_otp_alert);
    setRiskBoost(res.active_risk_boost);
    setWarnings(res.warnings);
  };

  const handleAnswer = async (markedSuspicious: boolean) => {
    const scenario = scenarios[currentIdx];
    if (!scenario) return;
    const res = await api.submitTrainingAnswer({
      scenario_id: scenario.id,
      user_marked_suspicious: markedSuspicious,
    });
    setFeedback(res);
    setTrainingCount((c) => c + 1);
    if (res.correct) setTrainingScore((s) => s + 100);
  };

  const activeScenario = scenarios[currentIdx];

  const badgeClassForClassification = (cls: AnalyzeResult['classification']) => {
    if (cls === 'SCAM') return 'badge-red';
    if (cls === 'UNCERTAIN') return 'badge-amber';
    return 'badge-green';
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Scam &amp; Device Threat Protection</h2>
          <p>
            Powered by pretrained <code>shravan37/kavach-scam-classifier</code> (int8 ONNX) +
            Indian UPI contextual rules.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {modelHealth && (
            <span className={`badge ${modelHealth.model_loaded ? 'badge-green' : 'badge-amber'}`}>
              <Cpu size={12} />{' '}
              {modelHealth.model_loaded
                ? `ONNX Ready (thr ${modelHealth.decision_threshold})`
                : 'Model Loading / Unavailable'}
            </span>
          )}
          <span className={`badge ${riskBoost > 0 ? 'badge-amber' : 'badge-green'}`}>
            Active Threat Boost: +{riskBoost}
          </span>
        </div>
      </div>

      {limitations && (
        <div className="alert alert-info">
          <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <span>
            <strong>Platform &amp; Privacy Notice:</strong> {limitations}
          </span>
        </div>
      )}

      <div className="grid-2" style={{ marginBottom: 20 }}>
        <div className="card">
          <div className="card-title">
            <MessageSquareWarning size={18} color="var(--primary-dark)" /> Kavach Scam Classifier
            (SMS / WhatsApp)
          </div>

          <form onSubmit={handleScan}>
            <div className="form-group">
              <label>Message Source</label>
              <select
                className="input"
                value={channel}
                onChange={(e) => setChannel(e.target.value as ScanChannel)}
              >
                <option value="sms">SMS Message</option>
                <option value="whatsapp">WhatsApp Message</option>
                <option value="payment_request">Suspicious Payment Request</option>
                <option value="other">Other</option>
              </select>
            </div>
            <div className="form-group">
              <label>Paste Message to Analyse (Never enter real OTPs or UPI PINs)</label>
              <textarea
                className="input"
                rows={4}
                placeholder="e.g. Dear customer Your Electricity power will be disconnected tonight at 9:30 pm. Call this number immediately."
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                maxLength={2000}
                required
              />
              <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)', textAlign: 'right' }}>
                {message.length} / 2000
              </div>
            </div>
            <button type="submit" className="btn btn-primary" disabled={scanning}>
              {scanning ? (
                <>
                  <Loader2 size={16} className="spin" /> Analysing with ONNX Model...
                </>
              ) : (
                'Analyse Message'
              )}
            </button>
          </form>

          {scanError && (
            <div className="alert alert-error" style={{ marginTop: 14 }}>
              {scanError}
            </div>
          )}

          {scanResult && (
            <div
              style={{
                marginTop: 16,
                padding: 16,
                borderRadius: 12,
                background: 'var(--bg-page)',
                border: '1px solid var(--border-light)',
              }}
            >
              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginBottom: 12,
                }}
              >
                <span style={{ fontWeight: 700, fontSize: '1rem' }}>
                  Result: {scanResult.classification}
                </span>
                <span className={`badge ${badgeClassForClassification(scanResult.classification)}`}>
                  {scanResult.risk_level} Risk
                </span>
              </div>

              {/* Scam probability visualization */}
              <div style={{ marginBottom: 12 }}>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    fontSize: '0.84rem',
                    marginBottom: 4,
                  }}
                >
                  <span>
                    <strong>Scam Probability</strong> (raw softmax, uncalibrated)
                  </span>
                  <strong>{scanResult.scam_probability_percent.toFixed(1)}%</strong>
                </div>
                <div
                  style={{
                    height: 10,
                    borderRadius: 99,
                    background: 'var(--bg-subtle)',
                    overflow: 'hidden',
                  }}
                >
                  <div
                    style={{
                      height: '100%',
                      width: `${Math.min(100, Math.max(0, scanResult.scam_probability_percent))}%`,
                      background:
                        scanResult.scam_probability_percent >= 45
                          ? 'var(--danger)'
                          : scanResult.scam_probability_percent >= 25
                          ? 'var(--warning)'
                          : 'var(--success)',
                      transition: 'width 0.3s ease',
                    }}
                  />
                </div>
                <div
                  style={{
                    display: 'flex',
                    justifyContent: 'space-between',
                    fontSize: '0.78rem',
                    color: 'var(--text-muted)',
                    marginTop: 6,
                  }}
                >
                  <span>
                    Model Confidence: <strong>{scanResult.confidence_percent.toFixed(1)}%</strong>
                  </span>
                  <span>
                    Threshold: {scanResult.decision_threshold} • {scanResult.inference_latency_ms} ms
                  </span>
                </div>
              </div>

              {/* Highlighted preview */}
              <div
                style={{
                  background: '#ffffff',
                  border: '1px solid var(--border-light)',
                  borderRadius: 8,
                  padding: 10,
                  fontSize: '0.84rem',
                  marginBottom: 10,
                }}
              >
                <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginBottom: 4 }}>
                  Highlighted Preview (sensitive digits redacted)
                </div>
                {renderHighlightedText(scanResult.redacted_preview, scanResult.suspicious_phrases)}
              </div>

              {scanResult.contextual_rule_matches.length > 0 && (
                <div style={{ marginBottom: 10 }}>
                  <div style={{ fontSize: '0.8rem', fontWeight: 600, marginBottom: 6 }}>
                    Indian UPI Contextual Warnings:
                  </div>
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
                    {scanResult.contextual_rule_matches.map((r) => (
                      <span
                        key={r.category}
                        className={`badge ${r.severity === 'critical' ? 'badge-red' : 'badge-amber'}`}
                        title={r.explanation}
                      >
                        {r.label}
                      </span>
                    ))}
                  </div>
                </div>
              )}

              <p style={{ fontSize: '0.83rem', color: 'var(--text-muted)', marginBottom: 8 }}>
                <strong>Explanation:</strong> {scanResult.explanation}
              </p>
              <p style={{ fontSize: '0.84rem', fontWeight: 600, color: 'var(--primary-dark)' }}>
                Recommended action: {scanResult.recommended_action}
              </p>
              {scanResult.threat_indicators_emitted.length > 0 && (
                <div style={{ fontSize: '0.76rem', color: 'var(--warning)', marginTop: 8 }}>
                  Threat indicators sent to Modules 2 &amp; 3:{' '}
                  <code>{scanResult.threat_indicators_emitted.join(', ')}</code> (payments are NOT
                  auto-blocked).
                </div>
              )}
              <div style={{ fontSize: '0.72rem', color: 'var(--text-muted)', marginTop: 6 }}>
                {scanResult.probability_calibration_note}
              </div>
            </div>
          )}
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 20 }}>
          <div className="card">
            <div className="card-title">
              <PhoneCall size={18} color="var(--primary-dark)" /> Manual Safety Toggles (Web)
            </div>
            <p style={{ fontSize: '0.84rem', color: 'var(--text-muted)', marginBottom: 14 }}>
              Active flags automatically elevate transaction risk in Module 3.
            </p>

            <label
              style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12, cursor: 'pointer' }}
            >
              <input
                type="checkbox"
                checked={onCall}
                onChange={(e) => toggleSignal('on_active_call', e.target.checked)}
              />
              <span>
                <strong>I am currently on a call</strong> — warn &amp; verify unexpected payment requests
              </span>
            </label>

            <label
              style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12, cursor: 'pointer' }}
            >
              <input
                type="checkbox"
                checked={screenShare}
                onChange={(e) => toggleSignal('screen_sharing_active', e.target.checked)}
              />
              <span>
                <MonitorUp size={14} style={{ verticalAlign: 'middle', marginRight: 4 }} />
                <strong>Screen sharing may be active</strong> — stop sharing before paying
              </span>
            </label>

            <label
              style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 16, cursor: 'pointer' }}
            >
              <input
                type="checkbox"
                checked={unexpectedOtp}
                onChange={(e) => toggleSignal('unexpected_otp_alert', e.target.checked)}
              />
              <span>
                <strong>I received an unexpected OTP</strong> (never enter the OTP here)
              </span>
            </label>

            {warnings.length > 0 && (
              <div className="alert alert-error" style={{ flexDirection: 'column', gap: 6, marginBottom: 0 }}>
                {warnings.map((w, i) => (
                  <div key={i} style={{ display: 'flex', gap: 6, alignItems: 'flex-start' }}>
                    <AlertTriangle size={15} style={{ flexShrink: 0, marginTop: 2 }} />
                    <span>{w}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="card">
            <div className="card-title">
              <History size={18} color="var(--primary-dark)" /> Recent Scam Scans ({history.length})
            </div>
            {history.length === 0 ? (
              <p style={{ color: 'var(--text-muted)', fontSize: '0.86rem' }}>
                No scans yet. Message contents are never stored.
              </p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Prob.</th>
                      <th>Risk</th>
                      <th>Time</th>
                    </tr>
                  </thead>
                  <tbody>
                    {history.slice(0, 6).map((item) => (
                      <tr key={item.id}>
                        <td style={{ fontWeight: 600 }}>{item.scam_probability.toFixed(1)}%</td>
                        <td>
                          <span
                            className={`badge ${
                              item.risk_classification === 'Low'
                                ? 'badge-green'
                                : item.risk_classification === 'Medium'
                                ? 'badge-amber'
                                : 'badge-red'
                            }`}
                          >
                            {item.risk_classification}
                          </span>
                        </td>
                        <td style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                          {new Date(item.created_at).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-title" style={{ justifyContent: 'space-between' }}>
          <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <GraduationCap size={18} color="var(--primary-dark)" /> Scam Awareness Training
          </span>
          <span className="badge badge-blue">
            Score: {trainingCount > 0 ? Math.round(trainingScore / trainingCount) : 0}% ({trainingCount}{' '}
            answered)
          </span>
        </div>

        {activeScenario && (
          <div>
            <div style={{ padding: 14, borderRadius: 12, background: 'var(--bg-page)', marginBottom: 14 }}>
              <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: 4 }}>
                {activeScenario.channel} • From: <strong>{activeScenario.sender}</strong>
              </div>
              <div style={{ fontSize: '0.94rem', fontWeight: 500 }}>{activeScenario.message}</div>
            </div>

            {!feedback ? (
              <div style={{ display: 'flex', gap: 10 }}>
                <button className="btn btn-primary" onClick={() => handleAnswer(true)}>
                  Mark Suspicious
                </button>
                <button className="btn btn-outline" onClick={() => handleAnswer(false)}>
                  Mark Safe
                </button>
              </div>
            ) : (
              <div>
                <div className={`alert ${feedback.correct ? 'alert-success' : 'alert-error'}`}>
                  <CheckCircle2 size={18} style={{ flexShrink: 0 }} />
                  <div>
                    <strong>{feedback.correct ? 'Correct!' : 'Not quite right.'}</strong>{' '}
                    {feedback.explanation}
                    {feedback.expected_indicators.length > 0 && (
                      <div style={{ marginTop: 6, fontSize: '0.82rem' }}>
                        <strong>Key indicators:</strong> {feedback.expected_indicators.join(' • ')}
                      </div>
                    )}
                  </div>
                </div>
                <button
                  className="btn btn-secondary btn-sm"
                  onClick={() => {
                    setFeedback(null);
                    setCurrentIdx((i) => (i + 1) % scenarios.length);
                  }}
                >
                  Next Scenario
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
