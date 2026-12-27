import React, { useEffect, useRef, useState } from 'react';
import {
  Search,
  ShieldCheck,
  Clock,
  FileUp,
  AlertTriangle,
  CheckCircle2,
  Send,
  XCircle,
  Users,
  History,
  Download,
  Sun,
  Moon,
  Copy,
  Check,
  Eye,
} from 'lucide-react';
import { api } from '../api';
import type { Transaction } from '../types';

interface GatewayPaymentViewProps {
  onBalanceChanged: () => void;
  liveTick: number;
}

type HubTab = 'send' | 'bill' | 'pending' | 'history';
type HistoryFilter = 'all' | 'immediate' | 'pending' | 'completed' | 'reversed' | 'bill' | 'failed';

function formatCountdown(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  return `${String(hrs).padStart(2, '0')}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

function downloadReceipt(record: {
  id: string;
  recipient: string;
  upi_id: string;
  amount: number;
  status: string;
  mode: string;
  created_at: string;
  note?: string | null;
  decision_reason?: string;
}) {
  const content = [
    '=========================================',
    '      KavachUPI — Payment Receipt        ',
    '  (Simulated Prototype Payment Record)   ',
    '=========================================',
    `Transaction ID : ${record.id}`,
    `Recipient Name : ${record.recipient}`,
    `Recipient UPI  : ${record.upi_id}`,
    `Amount         : INR ${record.amount.toLocaleString('en-IN')}`,
    `Status         : ${record.status}`,
    `Processing Mode: ${record.mode}`,
    `Date & Time    : ${new Date(record.created_at).toLocaleString()}`,
    record.note ? `Note           : ${record.note}` : '',
    record.decision_reason ? `Decision Info  : ${record.decision_reason}` : '',
    '=========================================',
  ]
    .filter(Boolean)
    .join('\n');

  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `kavachupi-receipt-${record.id.slice(0, 8)}.txt`;
  a.click();
  URL.revokeObjectURL(url);
}

export const GatewayPaymentView: React.FC<GatewayPaymentViewProps> = ({
  onBalanceChanged,
  liveTick,
}) => {
  const [hubTab, setHubTab] = useState<HubTab>('send');
  const [phone, setPhone] = useState('');
  const [lookup, setLookup] = useState<Awaited<ReturnType<typeof api.lookupRecipient>> | null>(null);
  const [confirmedRecipient, setConfirmedRecipient] = useState(false);

  const [limitStatus, setLimitStatus] = useState<Awaited<
    ReturnType<typeof api.getGatewayLimitStatus>
  > | null>(null);
  const [savedContacts, setSavedContacts] = useState<
    Awaited<ReturnType<typeof api.getGatewaySavedContacts>>
  >([]);

  const [amount, setAmount] = useState('');
  const [note, setNote] = useState('');
  const [demoPin, setDemoPin] = useState('');

  // Bill payment state (automatic OCR extraction — no manual entry)
  const [billFile, setBillFile] = useState<File | null>(null);
  const [billPreviewUrl, setBillPreviewUrl] = useState<string | null>(null);
  const [sourceType, setSourceType] = useState<'camera' | 'gallery' | 'pdf'>('gallery');
  const [isHandwritten, setIsHandwritten] = useState(false);
  const [ocrProcessing, setOcrProcessing] = useState(false);
  const [billResult, setBillResult] = useState<any | null>(null);

  const [sentPayments, setSentPayments] = useState<any[]>([]);
  const [legacyTxns, setLegacyTxns] = useState<Transaction[]>([]);
  const [bills, setBills] = useState<any[]>([]);
  const [historyFilter, setHistoryFilter] = useState<HistoryFilter>('all');
  const [selectedDetail, setSelectedDetail] = useState<any | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(Date.now());
  const releasingRef = useRef(false);

  // Complaint modal state
  const [complaintTarget, setComplaintTarget] = useState<string | null>(null);
  const [complaintCat, setComplaintCat] = useState('Suspected Scam / Coercion');
  const [complaintDesc, setComplaintDesc] = useState('');
  const [evidenceNote, setEvidenceNote] = useState('');
  const [submittingComplaint, setSubmittingComplaint] = useState(false);

  const [msg, setMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [loading, setLoading] = useState(false);

  const loadData = async () => {
    try {
      const [sent, billList, lim, contacts, legacy] = await Promise.all([
        api.listSentGatewayPayments(),
        api.listBills(),
        api.getGatewayLimitStatus(),
        api.getGatewaySavedContacts(),
        api.listTransactions(),
      ]);
      setSentPayments(sent);
      setBills(billList);
      setLimitStatus(lim);
      setSavedContacts(contacts);
      setLegacyTxns(legacy);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadData();
  }, [liveTick]);

  // Live 1-second countdown tick — zero page reloads
  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  // Automatically release & transfer funds when any 1-hour countdown hits 00:00:00
  useEffect(() => {
    const hasDue = sentPayments.some(
      (p) =>
        p.status === 'PENDING_RELEASE' &&
        p.release_at &&
        new Date(p.release_at).getTime() <= nowMs
    );
    if (!hasDue || releasingRef.current) return;
    releasingRef.current = true;
    api
      .releaseDueGatewayPayments()
      .then((res) => {
        if (res.released_count > 0) {
          setMsg({
            type: 'success',
            text: `1-hour countdown completed — amount transferred successfully! (${res.released_count} payment${res.released_count > 1 ? 's' : ''} completed)`,
          });
          onBalanceChanged();
        }
        return loadData();
      })
      .catch(() => {})
      .finally(() => {
        releasingRef.current = false;
      });
  }, [nowMs, sentPayments]);

  const handleCopyId = async (id: string) => {
    try {
      await navigator.clipboard.writeText(id);
      setCopiedId(id);
      setTimeout(() => setCopiedId((p) => (p === id ? null : p)), 2000);
    } catch {
      // ignore
    }
  };

  const runLookup = async (rawPhone: string) => {
    setMsg(null);
    setConfirmedRecipient(false);
    setBillResult(null);
    try {
      const res = await api.lookupRecipient(rawPhone);
      setLookup(res);
      if (!res.registered) {
        setMsg({ type: 'error', text: res.message });
      }
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Lookup failed' });
    }
  };

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    await runLookup(phone);
  };

  const handleSelectSavedContact = async (c: (typeof savedContacts)[number]) => {
    if (!c.is_registered || !c.phone) {
      setMsg({ type: 'error', text: 'This saved contact is not registered on KavachUPI.' });
      return;
    }
    setPhone(c.phone);
    await runLookup(c.phone);
  };

  // Cleanup object URL when bill preview changes or unmounts
  useEffect(() => {
    return () => {
      if (billPreviewUrl) URL.revokeObjectURL(billPreviewUrl);
    };
  }, [billPreviewUrl]);

  const runBillOcr = async (file: File, handwrittenFlag: boolean) => {
    if (!lookup?.registered) {
      setMsg({ type: 'error', text: 'Please verify a registered recipient before uploading a bill.' });
      return;
    }
    setMsg(null);
    setBillResult(null);
    setOcrProcessing(true);
    try {
      const fd = new FormData();
      fd.append('file', file);
      fd.append('recipient_phone', phone);
      fd.append('source_type', sourceType);
      fd.append('is_handwritten', String(handwrittenFlag));

      const res = await api.verifyBillUpload(fd);
      setBillResult(res);
      if (res.total_amount != null && Number(res.total_amount) > 0) {
        setAmount(String(res.total_amount));
      } else {
        setAmount('');
      }
      setMsg({
        type:
          res.verification_status === 'VERIFIED'
            ? 'success'
            : 'error',
        text: `OCR Complete — Status: ${res.verification_status}. ${res.notes}`,
      });
      await loadData();
    } catch (err: unknown) {
      setAmount('');
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Automatic OCR failed' });
    } finally {
      setOcrProcessing(false);
    }
  };

  const handleBillFileChange = async (file: File | null) => {
    if (billPreviewUrl) {
      URL.revokeObjectURL(billPreviewUrl);
      setBillPreviewUrl(null);
    }
    setBillFile(file);
    setBillResult(null);
    setAmount('');
    if (!file) return;
    if (file.type.startsWith('image/')) {
      setBillPreviewUrl(URL.createObjectURL(file));
    }
    // Automatically start OCR immediately on upload — no manual submit needed
    await runBillOcr(file, isHandwritten);
  };

  const handlePay = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lookup?.registered || !confirmedRecipient) return;
    const modeToUse = hubTab === 'bill' ? 'BILL_PAYMENT' : 'STANDARD';
    if (modeToUse === 'BILL_PAYMENT') {
      if (!billResult || billResult.verification_status !== 'VERIFIED' || !billResult.total_amount) {
        setMsg({ type: 'error', text: 'Only VERIFIED bills with an extracted payable amount can be paid.' });
        return;
      }
    }
    const lockedAmount = modeToUse === 'BILL_PAYMENT' ? Number(billResult.total_amount) : Number(amount);
    setMsg(null);
    setLoading(true);
    try {
      const idempotencyKey = `gw-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;
      const res = await api.initiateGatewayPayment({
        recipient_phone: phone,
        amount: lockedAmount,
        demo_pin: demoPin,
        idempotency_key: idempotencyKey,
        note: note || undefined,
        payment_type: modeToUse,
        bill_document_id: modeToUse === 'BILL_PAYMENT' ? billResult?.id : undefined,
      });
      setAmount('');
      setNote('');
      setDemoPin('');
      if (modeToUse === 'BILL_PAYMENT') {
        setBillFile(null);
        setBillResult(null);
        if (billPreviewUrl) {
          URL.revokeObjectURL(billPreviewUrl);
          setBillPreviewUrl(null);
        }
      }
      setMsg({
        type: 'success',
        text: `${res.status} (${res.gateway_mode}) • Txn ID: ${res.id} — ${res.decision_reason}`,
      });
      onBalanceChanged();
      await loadData();
      if (res.status === 'PENDING_RELEASE') {
        setHubTab('pending');
      }
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Payment failed' });
    } finally {
      setLoading(false);
    }
  };

  const handleFileComplaint = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!complaintTarget || submittingComplaint) return;
    setMsg(null);
    setSubmittingComplaint(true);
    try {
      const res = await api.fileGatewayComplaint(complaintTarget, {
        category: complaintCat,
        description: complaintDesc,
        evidence_note: evidenceNote || undefined,
      });
      setComplaintTarget(null);
      setComplaintDesc('');
      setEvidenceNote('');
      const revId = res?.reversal?.id || 'N/A';
      const refundAmt = res?.reversal?.amount ?? res?.amount ?? 0;
      setMsg({
        type: 'success',
        text: `Transaction REVERSED! ₹${Number(refundAmt).toLocaleString('en-IN')} credited back to your available balance. Reversal Ref: ${revId}`,
      });
      onBalanceChanged();
      await loadData();
      setHistoryFilter('reversed');
      setHubTab('history');
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Complaint failed' });
    } finally {
      setSubmittingComplaint(false);
    }
  };

  const remainingFor = (p: any) => {
    if (p.status !== 'PENDING_RELEASE' || !p.release_at) return 0;
    return Math.max(0, Math.floor((new Date(p.release_at).getTime() - nowMs) / 1000));
  };

  const pendingPayments = sentPayments.filter(
    (p) => p.status === 'PENDING_RELEASE' || p.status === 'COMPLAINT_PENDING'
  );

  // Merge gateway payments + legacy Module 1 transactions into unified Payment History (deduplicated)
  const gwLinkedLegacyIds = new Set(sentPayments.map((p) => p.sender_txn_id).filter(Boolean));
  const unifiedHistory = [
    ...sentPayments.map((p) => ({
      id: p.id,
      recipient: p.recipient_verified_name,
      upi_id: p.recipient_upi_id,
      amount: Number(p.amount),
      status: p.status,
      mode: p.gateway_mode,
      payment_type: p.payment_type,
      created_at: p.created_at,
      note: p.note,
      decision_reason: p.decision_reason,
      risk_score: p.risk_score,
      risk_category: p.risk_category,
      raw: p,
    })),
    ...legacyTxns
      .filter((t) => !gwLinkedLegacyIds.has(t.id))
      .map((t) => ({
        id: t.id,
        recipient: t.recipient_name,
        upi_id: t.recipient_upi_id,
        amount: Number(t.amount),
        status: t.status.toUpperCase(),
        mode: 'LEGACY_SIMULATED',
        payment_type: 'STANDARD',
        created_at: t.created_at,
        note: t.note,
        decision_reason: 'Recorded via Module 1 transaction history.',
        risk_score: t.risk_score ? Number(t.risk_score) : null,
        risk_category: null,
        raw: t,
      })),
  ].sort((a, b) => new Date(b.created_at).getTime() - new Date(a.created_at).getTime());

  const filteredHistory = unifiedHistory.filter((item) => {
    if (historyFilter === 'all') return true;
    if (historyFilter === 'immediate') return item.mode === 'IMMEDIATE' || item.mode === 'BILL_FAST_TRACK';
    if (historyFilter === 'pending') return item.status === 'PENDING_RELEASE' || item.status === 'COMPLAINT_PENDING';
    if (historyFilter === 'completed') return item.status === 'COMPLETED';
    if (historyFilter === 'reversed') return item.status === 'REVERSED';
    if (historyFilter === 'bill') return item.payment_type === 'BILL_PAYMENT';
    if (historyFilter === 'failed') return item.status === 'REJECTED' || item.status === 'FAILED' || item.status === 'CANCELLED';
    return true;
  });

  const numericAmount = Number(amount || 0);
  const willDelayByLimit =
    limitStatus && numericAmount > 0 && numericAmount > limitStatus.active_limit;

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Protected Pay — Central Payment Hub</h2>
          <p>
            Send money, verified saved contacts, AI bill payments, 1-hour protected gateway,
            complaints, receipts &amp; full payment history.
          </p>
        </div>
        {limitStatus && (
          <div className="badge badge-blue" style={{ padding: '6px 12px', fontSize: '0.82rem' }}>
            {limitStatus.window === 'daytime' ? <Sun size={14} /> : <Moon size={14} />}{' '}
            {limitStatus.window === 'daytime' ? 'Daytime' : 'Night-time'} Limit: ₹
            {limitStatus.active_limit.toLocaleString('en-IN')} ({limitStatus.server_local_time})
          </div>
        )}
      </div>

      {/* Central Hub Tabs */}
      <div style={{ display: 'flex', gap: 8, marginBottom: 18, flexWrap: 'wrap' }}>
        <button
          className={`btn ${hubTab === 'send' ? 'btn-primary' : 'btn-outline'}`}
          onClick={() => setHubTab('send')}
        >
          <Send size={15} /> Send Money
        </button>
        <button
          className={`btn ${hubTab === 'bill' ? 'btn-primary' : 'btn-outline'}`}
          onClick={() => setHubTab('bill')}
        >
          <FileUp size={15} /> Bill Payment
        </button>
        <button
          className={`btn ${hubTab === 'pending' ? 'btn-primary' : 'btn-outline'}`}
          onClick={() => setHubTab('pending')}
        >
          <Clock size={15} /> Pending Payments ({pendingPayments.length})
        </button>
        <button
          className={`btn ${hubTab === 'history' ? 'btn-primary' : 'btn-outline'}`}
          onClick={() => setHubTab('history')}
        >
          <History size={15} /> Payment History ({unifiedHistory.length})
        </button>
      </div>

      {msg && (
        <div className={`alert ${msg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {msg.text}
        </div>
      )}

      {/* SEND MONEY & BILL PAYMENT TABS */}
      {(hubTab === 'send' || hubTab === 'bill') && (
        <div className="grid-2" style={{ marginBottom: 20 }}>
          <div className="card">
            <div className="card-title">
              <Search size={18} color="var(--primary-dark)" /> Step 1: Verify Registered Recipient
            </div>
            <form onSubmit={handleLookup} style={{ display: 'flex', gap: 8, marginBottom: 14 }}>
              <input
                className="input"
                placeholder="Recipient mobile number (10 digits)"
                value={phone}
                onChange={(e) => {
                  setPhone(e.target.value);
                  setLookup(null);
                  setConfirmedRecipient(false);
                }}
                required
              />
              <button type="submit" className="btn btn-primary btn-sm">
                Lookup
              </button>
            </form>

            {lookup && lookup.registered && (
              <div
                style={{
                  padding: 14,
                  borderRadius: 12,
                  background: 'var(--bg-page)',
                  border: '1px solid var(--border-light)',
                  marginBottom: 14,
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                  <div>
                    <div style={{ fontWeight: 700, fontSize: '1rem', display: 'flex', alignItems: 'center', gap: 6 }}>
                      <ShieldCheck size={16} color="var(--success)" /> {lookup.verified_name}
                    </div>
                    <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                      {lookup.masked_phone} • {lookup.upi_id}
                    </div>
                  </div>
                  <span className={`badge ${lookup.is_saved_contact ? 'badge-green' : 'badge-amber'}`}>
                    {lookup.is_saved_contact ? 'Saved Contact' : 'Unsaved Contact'}
                  </span>
                </div>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 10, fontSize: '0.84rem' }}>
                  <input
                    type="checkbox"
                    checked={confirmedRecipient}
                    onChange={(e) => setConfirmedRecipient(e.target.checked)}
                  />
                  I confirm this verified recipient account name is who I intend to pay.
                </label>
              </div>
            )}

            {lookup && lookup.registered && confirmedRecipient && (
              <form onSubmit={handlePay}>
                {hubTab === 'send' && (
                  <div className="form-group">
                    <label>Amount (₹)</label>
                    <input
                      className="input"
                      type="number"
                      min="1"
                      step="0.01"
                      value={amount}
                      onChange={(e) => setAmount(e.target.value)}
                      required
                    />
                    {willDelayByLimit && (
                      <div style={{ fontSize: '0.78rem', color: 'var(--warning)', marginTop: 4 }}>
                        Exceeds your {limitStatus?.window} limit (₹
                        {limitStatus?.active_limit.toLocaleString('en-IN')}) — will route to the{' '}
                        <strong>1-hour Protected Payment Gateway</strong> instead of rejecting.
                      </div>
                    )}
                  </div>
                )}

                {hubTab === 'bill' && (
                  <div
                    style={{
                      padding: 14,
                      borderRadius: 12,
                      background: 'var(--bg-page)',
                      marginBottom: 14,
                      border: '1px dashed var(--primary)',
                    }}
                  >
                    <div style={{ fontWeight: 700, fontSize: '0.92rem', marginBottom: 4 }}>
                      Automatic AI Bill OCR &amp; Verification
                    </div>
                    <p style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginBottom: 10 }}>
                      Upload a printed or handwritten bill (camera, gallery, or PDF). OCR automatically extracts Shop Name, optional Customer Name, GSTIN, and the locked final payable amount.
                    </p>
                    <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 8 }}>
                      <select
                        className="input"
                        value={sourceType}
                        onChange={(e) => setSourceType(e.target.value as any)}
                      >
                        <option value="gallery">Gallery Image</option>
                        <option value="camera">Camera Capture</option>
                        <option value="pdf">PDF Invoice</option>
                      </select>
                      <input
                        className="input"
                        type="file"
                        accept="image/*,application/pdf,.txt"
                        capture={sourceType === 'camera' ? 'environment' : undefined}
                        onChange={(e) => handleBillFileChange(e.target.files?.[0] || null)}
                      />
                    </div>
                    <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: '0.8rem', marginBottom: 10 }}>
                      <input
                        type="checkbox"
                        checked={isHandwritten}
                        onChange={(e) => {
                          const next = e.target.checked;
                          setIsHandwritten(next);
                          if (billFile) runBillOcr(billFile, next);
                        }}
                      />
                      Handwritten bill (routes uncertain extractions to manual review)
                    </label>

                    {ocrProcessing && (
                      <div
                        style={{
                          padding: 14,
                          borderRadius: 10,
                          background: '#eff6ff',
                          border: '1px solid #bfdbfe',
                          color: 'var(--primary-dark)',
                          fontSize: '0.84rem',
                          fontWeight: 600,
                          textAlign: 'center',
                        }}
                      >
                        Running automatic OCR &amp; GSTIN verification... Please wait.
                      </div>
                    )}

                    {billFile && !ocrProcessing && billResult && (
                      <div
                        style={{
                          marginTop: 8,
                          padding: 12,
                          borderRadius: 10,
                          background: '#ffffff',
                          border: '1px solid var(--border-light)',
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                          <strong style={{ fontSize: '0.88rem' }}>OCR Result Screen</strong>
                          <span
                            className={`badge ${
                              billResult.verification_status === 'VERIFIED'
                                ? 'badge-green'
                                : billResult.verification_status === 'REJECTED'
                                ? 'badge-red'
                                : 'badge-amber'
                            }`}
                          >
                            {billResult.verification_status}
                          </span>
                        </div>

                        {billPreviewUrl && (
                          <div style={{ marginBottom: 10, textAlign: 'center' }}>
                            <img
                              src={billPreviewUrl}
                              alt="Uploaded bill preview"
                              style={{
                                maxWidth: '100%',
                                maxHeight: 190,
                                borderRadius: 8,
                                border: '1px solid var(--border-light)',
                                objectFit: 'contain',
                              }}
                            />
                          </div>
                        )}

                        <div style={{ display: 'grid', gridTemplateColumns: '1fr', gap: 6, fontSize: '0.84rem' }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid var(--bg-subtle)' }}>
                            <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>SHOP NAME</span>
                            <strong>{billResult.business_name || 'Not detected'}</strong>
                          </div>

                          {billResult.customer_name && (
                            <div style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid var(--bg-subtle)' }}>
                              <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>CUSTOMER NAME</span>
                              <strong>{billResult.customer_name}</strong>
                            </div>
                          )}

                          <div style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 0', borderBottom: '1px solid var(--bg-subtle)' }}>
                            <span style={{ color: 'var(--text-muted)', fontWeight: 600 }}>GST NUMBER</span>
                            <code>{billResult.gstin || 'Not detected'}</code>
                          </div>

                          <div
                            style={{
                              display: 'flex',
                              justifyContent: 'space-between',
                              alignItems: 'center',
                              padding: '8px 10px',
                              marginTop: 4,
                              borderRadius: 8,
                              background: 'var(--primary-soft)',
                              border: '1px solid #bfdbfe',
                            }}
                          >
                            <div>
                              <div style={{ fontSize: '0.72rem', fontWeight: 700, color: 'var(--primary-dark)' }}>
                                BILL AMOUNT (LOCKED)
                              </div>
                              <div style={{ fontSize: '0.7rem', color: 'var(--text-muted)' }}>
                                Read-only — extracted from bill
                              </div>
                            </div>
                            <strong style={{ fontSize: '1.15rem', color: 'var(--primary-dark)' }}>
                              {billResult.total_amount != null
                                ? `₹${Number(billResult.total_amount).toLocaleString('en-IN')}`
                                : 'Not detected'}
                            </strong>
                          </div>
                        </div>

                        {Array.isArray(billResult.checks) && billResult.checks.length > 0 && (
                          <div style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 4 }}>
                            {billResult.checks.map((chk: any, idx: number) => {
                              const label =
                                chk.severity || (chk.passed ? 'PASS' : 'FAIL');
                              return (
                                <div
                                  key={idx}
                                  style={{
                                    fontSize: '0.74rem',
                                    color:
                                      label === 'PASS'
                                        ? 'var(--success)'
                                        : label === 'FAIL'
                                        ? 'var(--danger)'
                                        : 'var(--warning)',
                                  }}
                                >
                                  [{label}] {chk.check}: {chk.detail}
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                )}

                <div className="form-group">
                  <label>Note (Optional)</label>
                  <input className="input" value={note} onChange={(e) => setNote(e.target.value)} />
                </div>
                <div className="form-group">
                  <label>Demo Authorization PIN (Not a real UPI PIN)</label>
                  <input
                    className="input"
                    type="password"
                    inputMode="numeric"
                    maxLength={6}
                    value={demoPin}
                    onChange={(e) => setDemoPin(e.target.value)}
                    required
                  />
                </div>
                <button
                  type="submit"
                  className="btn btn-primary"
                  disabled={
                    loading ||
                    ocrProcessing ||
                    (hubTab === 'bill' &&
                      (!billResult ||
                        billResult.verification_status !== 'VERIFIED' ||
                        !billResult.total_amount))
                  }
                >
                  <Send size={15} />{' '}
                  {loading
                    ? 'Processing...'
                    : hubTab === 'bill' && billResult?.total_amount
                    ? `Confirm & Pay ₹${Number(billResult.total_amount).toLocaleString('en-IN')}`
                    : 'Authorize Payment'}
                </button>
              </form>
            )}
          </div>

          <div className="card">
            <div className="card-title">
              <Users size={18} color="var(--primary-dark)" /> Saved Contacts (Quick Select)
            </div>
            {savedContacts.length === 0 ? (
              <p style={{ color: 'var(--text-muted)', fontSize: '0.86rem' }}>
                No saved contacts yet. Add contacts in the Recipients tab.
              </p>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {savedContacts.map((c) => (
                  <div
                    key={c.id}
                    style={{
                      padding: 10,
                      borderRadius: 10,
                      border: '1px solid var(--border-light)',
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: '0.9rem' }}>
                        {c.is_registered ? c.verified_name : c.saved_label}{' '}
                        {c.is_trusted && <span className="badge badge-green">Trusted</span>}
                      </div>
                      <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                        {c.upi_id} {c.masked_phone ? `• ${c.masked_phone}` : '• Unregistered'}
                      </div>
                    </div>
                    <button
                      className="btn btn-secondary btn-sm"
                      disabled={!c.is_registered}
                      onClick={() => handleSelectSavedContact(c)}
                    >
                      Select
                    </button>
                  </div>
                ))}
              </div>
            )}

            {limitStatus && (
              <div
                style={{
                  marginTop: 16,
                  padding: 12,
                  borderRadius: 10,
                  background: 'var(--bg-page)',
                  fontSize: '0.8rem',
                  color: 'var(--text-muted)',
                }}
              >
                <strong>Active Limit Policy:</strong> Amounts &le; ₹
                {limitStatus.active_limit.toLocaleString('en-IN')} ({limitStatus.window}) process{' '}
                <strong>immediately</strong>. Amounts above trigger the{' '}
                <strong>1-hour protected gateway</strong>. Hard limits: Single ₹
                {limitStatus.max_single_transaction.toLocaleString('en-IN')} • Daily ₹
                {limitStatus.daily_limit.toLocaleString('en-IN')} (used today: ₹
                {limitStatus.used_today.toLocaleString('en-IN')}).
              </div>
            )}
          </div>
        </div>
      )}

      {/* PENDING PAYMENTS TAB */}
      {hubTab === 'pending' && (
        <div className="card" style={{ marginBottom: 20 }}>
          <div className="card-title">
            <Clock size={18} color="var(--primary-dark)" /> Pending 1-Hour Protected Gateway Payments ({pendingPayments.length})
          </div>
          {pendingPayments.length === 0 ? (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.88rem' }}>
              No pending payments awaiting release.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {pendingPayments.map((p) => (
                <div
                  key={p.id}
                  style={{
                    padding: 14,
                    borderRadius: 12,
                    border: '1px solid var(--border-light)',
                    background: p.status === 'COMPLAINT_PENDING' ? '#fef2f2' : '#ffffff',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <strong>
                      {p.recipient_verified_name} — ₹{p.amount.toLocaleString('en-IN')}
                    </strong>
                    <span className={`badge ${p.status === 'COMPLAINT_PENDING' ? 'badge-red' : 'badge-amber'}`}>
                      {p.status}
                    </span>
                  </div>
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)', marginTop: 4 }}>
                    ID: <code>{p.id}</code> • Initiated: {new Date(p.created_at).toLocaleString()}
                  </div>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginTop: 10 }}>
                    {p.status === 'PENDING_RELEASE' ? (
                      <>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, flex: 1, marginRight: 12 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                            <span
                              style={{
                                fontFamily: 'monospace',
                                fontSize: '1.15rem',
                                fontWeight: 700,
                                color: 'var(--primary-dark)',
                                background: 'var(--primary-soft)',
                                border: '1px solid var(--border-light)',
                                padding: '4px 12px',
                                borderRadius: 8,
                                letterSpacing: '0.06em',
                              }}
                            >
                              {formatCountdown(remainingFor(p))}
                            </span>
                            <span style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                              {remainingFor(p) === 0 ? 'Completing transfer...' : 'Countdown (1-hour protected window)'}
                            </span>
                          </div>
                          <div
                            style={{
                              height: 6,
                              borderRadius: 99,
                              background: 'var(--bg-subtle)',
                              overflow: 'hidden',
                              maxWidth: 260,
                            }}
                          >
                            <div
                              style={{
                                height: '100%',
                                width: `${Math.min(100, Math.max(0, (remainingFor(p) / 3600) * 100))}%`,
                                background: 'var(--primary)',
                                transition: 'width 1s linear',
                              }}
                            />
                          </div>
                        </div>
                        <button className="btn btn-danger btn-sm" onClick={() => setComplaintTarget(p.id)}>
                          <AlertTriangle size={13} /> Report Fraud
                        </button>
                      </>
                    ) : (
                      <span style={{ color: 'var(--danger)', fontWeight: 600, fontSize: '0.84rem' }}>
                        Frozen pending admin fraud investigation
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* COMPLAINT FORM MODAL */}
      {complaintTarget && (
        <div className="card" style={{ marginBottom: 20, border: '2px solid var(--danger)' }}>
          <div className="card-title" style={{ justifyContent: 'space-between' }}>
            <span style={{ color: 'var(--danger)' }}>Report Fraud &amp; Freeze Pending Release</span>
            <button className="btn btn-outline btn-sm" onClick={() => setComplaintTarget(null)}>
              <XCircle size={14} /> Close
            </button>
          </div>
          <form onSubmit={handleFileComplaint}>
            <div className="form-group">
              <label>Transaction ID</label>
              <input className="input" value={complaintTarget} disabled />
            </div>
            <div className="form-group">
              <label>Complaint Category</label>
              <select className="input" value={complaintCat} onChange={(e) => setComplaintCat(e.target.value)}>
                <option>Suspected Scam / Coercion</option>
                <option>Wrong Recipient</option>
                <option>Fake Product / Service</option>
                <option>Unauthorized Initiation</option>
              </select>
            </div>
            <div className="form-group">
              <label>Description</label>
              <textarea className="input" rows={3} value={complaintDesc} onChange={(e) => setComplaintDesc(e.target.value)} required />
            </div>
            <div className="form-group">
              <label>Optional Evidence Note</label>
              <input className="input" value={evidenceNote} onChange={(e) => setEvidenceNote(e.target.value)} />
            </div>
            <button type="submit" className="btn btn-danger" disabled={submittingComplaint}>
              {submittingComplaint ? 'Freezing & Reversing...' : 'Submit Complaint & Freeze Release Immediately'}
            </button>
          </form>
        </div>
      )}

      {/* PAYMENT HISTORY & RECEIPTS TAB */}
      {hubTab === 'history' && (
        <div className="card">
          <div className="card-title" style={{ justifyContent: 'space-between', flexWrap: 'wrap', gap: 8 }}>
            <span>
              <History size={18} color="var(--primary-dark)" style={{ verticalAlign: 'middle' }} /> Payment History &amp; Receipts
            </span>
            <select
              className="input"
              style={{ width: 190 }}
              value={historyFilter}
              onChange={(e) => setHistoryFilter(e.target.value as HistoryFilter)}
            >
              <option value="all">All Payments</option>
              <option value="immediate">Immediate Payments</option>
              <option value="pending">Pending Payments</option>
              <option value="completed">Completed Payments</option>
              <option value="reversed">Reversed Payments</option>
              <option value="bill">Bill Payments</option>
              <option value="failed">Failed / Cancelled</option>
            </select>
          </div>

          {filteredHistory.length === 0 ? (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.88rem' }}>
              No payments match this filter.
            </p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Transaction ID</th>
                    <th>Recipient</th>
                    <th>Amount</th>
                    <th>Mode</th>
                    <th>Status</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredHistory.map((item) => (
                    <tr key={item.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <code style={{ fontSize: '0.74rem' }} title={item.id}>
                            {item.id.slice(0, 8)}...
                          </code>
                          <button
                            className="btn btn-outline btn-sm"
                            style={{ padding: '2px 6px' }}
                            onClick={() => handleCopyId(item.id)}
                          >
                            {copiedId === item.id ? <Check size={12} color="var(--success)" /> : <Copy size={12} />}
                          </button>
                        </div>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{item.recipient}</div>
                        <div style={{ fontSize: '0.74rem', color: 'var(--text-muted)' }}>{item.upi_id}</div>
                      </td>
                      <td style={{ fontWeight: 700 }}>₹{item.amount.toLocaleString('en-IN')}</td>
                      <td><span className="badge badge-blue">{item.mode}</span></td>
                      <td>
                        <span
                          className={`badge ${
                            item.status === 'COMPLETED'
                              ? 'badge-green'
                              : item.status === 'REVERSED' || item.status === 'COMPLAINT_PENDING'
                              ? 'badge-red'
                              : 'badge-amber'
                          }`}
                        >
                          {item.status === 'COMPLETED' && <CheckCircle2 size={11} />} {item.status}
                        </span>
                      </td>
                      <td>
                        <div style={{ display: 'flex', gap: 6 }}>
                          <button
                            className="btn btn-outline btn-sm"
                            onClick={() => setSelectedDetail(item)}
                            title="View Details"
                          >
                            <Eye size={13} />
                          </button>
                          <button
                            className="btn btn-secondary btn-sm"
                            onClick={() => downloadReceipt(item)}
                            title="Download Receipt"
                          >
                            <Download size={13} />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {selectedDetail && (
            <div style={{ marginTop: 14, padding: 14, borderRadius: 12, background: 'var(--bg-page)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 6 }}>
                <strong>Transaction Details: {selectedDetail.id}</strong>
                <button className="btn btn-outline btn-sm" onClick={() => setSelectedDetail(null)}>
                  Close
                </button>
              </div>
              <div style={{ fontSize: '0.84rem', color: 'var(--text-muted)' }}>
                Recipient: {selectedDetail.recipient} ({selectedDetail.upi_id}) • Amount: ₹
                {selectedDetail.amount.toLocaleString('en-IN')} • Status: {selectedDetail.status} • Mode:{' '}
                {selectedDetail.mode}
              </div>
              <div style={{ fontSize: '0.82rem', marginTop: 4 }}>
                {selectedDetail.decision_reason}
              </div>
              {selectedDetail.raw?.reversal && (
                <div
                  style={{
                    marginTop: 10,
                    padding: 10,
                    borderRadius: 8,
                    background: '#eff6ff',
                    border: '1px solid #bfdbfe',
                    fontSize: '0.8rem',
                  }}
                >
                  <strong>Reversal Completed (Refunded to Available Balance)</strong>
                  <div>Reversal Reference ID: <code>{selectedDetail.raw.reversal.id}</code></div>
                  {selectedDetail.raw.complaint && (
                    <div>Complaint ID: <code>{selectedDetail.raw.complaint.id}</code></div>
                  )}
                  <div>Refund Amount: <strong>₹{Number(selectedDetail.raw.reversal.amount).toLocaleString('en-IN')}</strong></div>
                  <div>Reversal Timestamp: {new Date(selectedDetail.raw.reversal.created_at).toLocaleString()}</div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Bill Verification History */}
      {hubTab === 'bill' && bills.length > 0 && (
        <div className="card">
          <div className="card-title">Bill Payment Verification History ({bills.length})</div>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Shop Name</th>
                  <th>Customer</th>
                  <th>GSTIN</th>
                  <th>Invoice #</th>
                  <th>Amount</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {bills.map((b) => (
                  <tr key={b.id}>
                    <td>{b.business_name || '—'}</td>
                    <td>{b.customer_name || '—'}</td>
                    <td><code>{b.gstin || '—'}</code></td>
                    <td>{b.invoice_number || '—'}</td>
                    <td>{b.total_amount ? `₹${b.total_amount.toLocaleString('en-IN')}` : '—'}</td>
                    <td>
                      <span
                        className={`badge ${
                          b.verification_status === 'VERIFIED'
                            ? 'badge-green'
                            : b.verification_status === 'REJECTED'
                            ? 'badge-red'
                            : 'badge-amber'
                        }`}
                      >
                        {b.verification_status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
