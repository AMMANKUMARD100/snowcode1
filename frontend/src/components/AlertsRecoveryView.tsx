import React, { useEffect, useState } from 'react';
import {
  BellRing,
  Snowflake,
  FileWarning,
  XCircle,
  Check,
  ExternalLink,
  Phone,
} from 'lucide-react';
import { api } from '../api';
import type { Transaction, UserProfile } from '../types';

interface AlertsRecoveryViewProps {
  user: UserProfile;
  onRefreshUser: () => void;
}

export const AlertsRecoveryView: React.FC<AlertsRecoveryViewProps> = ({ user, onRefreshUser }) => {
  const [alerts, setAlerts] = useState<
    {
      id: string;
      alert_type: string;
      severity: string;
      title: string;
      message: string;
      secured_transaction_id?: string | null;
      is_read: boolean;
      can_cancel: boolean;
      created_at: string;
    }[]
  >([]);
  const [reports, setReports] = useState<
    {
      id: string;
      transaction_ref_id: string;
      recipient_upi_id: string;
      amount: number;
      status: string;
      portal_url: string;
      helpline: string;
      created_at: string;
    }[]
  >([]);
  const [prefs, setPrefs] = useState({
    in_app_enabled: true,
    email_enabled: true,
    sms_enabled: false,
    push_enabled: true,
  });
  const [transactions, setTransactions] = useState<Transaction[]>([]);

  // Golden Hour reporting form
  const [refId, setRefId] = useState('');
  const [recUpi, setRecUpi] = useState('');
  const [recName, setRecName] = useState('');
  const [amount, setAmount] = useState('');
  const [desc, setDesc] = useState('');
  const [approved, setApproved] = useState(false);
  const [msg, setMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadAll = async () => {
    try {
      const [al, rp, pf, txns] = await Promise.all([
        api.listAlerts(),
        api.listFraudReports(),
        api.getNotificationPrefs(),
        api.listTransactions(),
      ]);
      setAlerts(al);
      setReports(rp);
      setPrefs(pf);
      setTransactions(txns);
    } catch {
      // handled silently
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleFreezeToggle = async () => {
    setMsg(null);
    try {
      const res = await api.toggleAccountFreeze(!user.is_frozen);
      onRefreshUser();
      await loadAll();
      setMsg({ type: 'success', text: res.message });
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to toggle freeze' });
    }
  };

  const handleCancelFromAlert = async (txnId: string) => {
    setMsg(null);
    try {
      await api.cancelSecuredTxn(txnId);
      setMsg({ type: 'success', text: 'Pending simulated transaction cancelled.' });
      await loadAll();
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Could not cancel transaction' });
    }
  };

  const handleSavePrefs = async (next: typeof prefs) => {
    setPrefs(next);
    await api.updateNotificationPrefs(next);
  };

  const handleCreateReport = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await api.createFraudReport({
        transaction_ref_id: refId,
        recipient_upi_id: recUpi,
        recipient_name: recName || recUpi.split('@')[0],
        amount: Number(amount),
        transaction_timestamp: new Date().toISOString(),
        description: desc,
        user_approved: approved,
      });
      setRefId('');
      setRecUpi('');
      setRecName('');
      setAmount('');
      setDesc('');
      setApproved(false);
      await loadAll();
      setMsg({ type: 'success', text: 'Golden Hour cybercrime report draft prepared.' });
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to create report' });
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Alerts, Recovery &amp; Golden Hour Assistant</h2>
          <p>Respond to real-time security alerts, freeze your demo account, or prepare a 1930 cybercrime report.</p>
        </div>
        <button
          className={`btn ${user.is_frozen ? 'btn-primary' : 'btn-danger'}`}
          onClick={handleFreezeToggle}
        >
          <Snowflake size={16} />
          {user.is_frozen ? 'Unfreeze Simulated Account' : 'Freeze Simulated Account'}
        </button>
      </div>

      {msg && (
        <div className={`alert ${msg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {msg.text}
        </div>
      )}

      <div className="grid-2" style={{ marginBottom: 20 }}>
        <div className="card">
          <div className="card-title">
            <BellRing size={18} color="var(--primary-dark)" /> Recent Security Alerts ({alerts.length})
          </div>
          {alerts.length === 0 ? (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.88rem' }}>No alerts generated yet.</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {alerts.slice(0, 8).map((a) => (
                <div
                  key={a.id}
                  style={{
                    padding: 12,
                    borderRadius: 12,
                    border: '1px solid var(--border-light)',
                    background: a.is_read ? '#ffffff' : 'var(--bg-page)',
                  }}
                >
                  <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                    <strong style={{ fontSize: '0.9rem' }}>{a.title}</strong>
                    <span
                      className={`badge ${
                        a.severity === 'critical'
                          ? 'badge-red'
                          : a.severity === 'high'
                          ? 'badge-amber'
                          : 'badge-blue'
                      }`}
                    >
                      {a.severity}
                    </span>
                  </div>
                  <p style={{ fontSize: '0.82rem', color: 'var(--text-muted)', marginBottom: 8 }}>
                    {a.message}
                  </p>
                  <div style={{ display: 'flex', gap: 8 }}>
                    {!a.is_read && (
                      <button
                        className="btn btn-outline btn-sm"
                        onClick={async () => {
                          await api.markAlertRead(a.id);
                          await loadAll();
                        }}
                      >
                        <Check size={13} /> Mark Read
                      </button>
                    )}
                    {a.can_cancel && a.secured_transaction_id && (
                      <button
                        className="btn btn-danger btn-sm"
                        onClick={() => handleCancelFromAlert(a.secured_transaction_id!)}
                      >
                        <XCircle size={13} /> Cancel Pending Txn
                      </button>
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <FileWarning size={18} color="var(--primary-dark)" /> Golden Hour Reporting Assistant
          </div>
          <div className="alert alert-info" style={{ flexDirection: 'column', gap: 6 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
              <Phone size={15} />
              <strong>National Cybercrime Helpline: 1930</strong>
            </div>
            <a
              href="https://cybercrime.gov.in/"
              target="_blank"
              rel="noreferrer"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 4, fontWeight: 600 }}
            >
              Open Official Portal (cybercrime.gov.in) <ExternalLink size={13} />
            </a>
            <span style={{ fontSize: '0.78rem' }}>
              KavachUPI prepares drafts only and never auto-submits complaints or claims to reverse completed real UPI payments.
            </span>
          </div>

          <form onSubmit={handleCreateReport}>
            {transactions.length > 0 && (
              <div className="form-group">
                <label>Quick Select from Transaction History</label>
                <select
                  className="input"
                  value=""
                  onChange={(e) => {
                    const found = transactions.find((t) => t.id === e.target.value);
                    if (found) {
                      setRefId(found.id);
                      setRecUpi(found.recipient_upi_id);
                      setRecName(found.recipient_name);
                      setAmount(String(found.amount));
                    }
                  }}
                >
                  <option value="">-- Choose a transaction to auto-fill --</option>
                  {transactions.map((t) => (
                    <option key={t.id} value={t.id}>
                      {t.id.slice(0, 8)}... • {t.recipient_name} • ₹{Number(t.amount).toLocaleString('en-IN')}
                    </option>
                  ))}
                </select>
              </div>
            )}
            <div className="form-group">
              <label>Transaction Reference ID</label>
              <input className="input" placeholder="Paste or select a Transaction ID" value={refId} onChange={(e) => setRefId(e.target.value)} required />
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
              <div className="form-group">
                <label>Recipient UPI ID</label>
                <input className="input" value={recUpi} onChange={(e) => setRecUpi(e.target.value)} required />
              </div>
              <div className="form-group">
                <label>Amount (₹)</label>
                <input className="input" type="number" min="1" value={amount} onChange={(e) => setAmount(e.target.value)} required />
              </div>
            </div>
            <div className="form-group">
              <label>Suspicious Activity Description</label>
              <textarea className="input" rows={3} value={desc} onChange={(e) => setDesc(e.target.value)} required />
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 12, fontSize: '0.84rem' }}>
              <input type="checkbox" checked={approved} onChange={(e) => setApproved(e.target.checked)} />
              I approve preparing this report draft for manual portal submission.
            </label>
            <button type="submit" className="btn btn-primary">
              Prepare Golden Hour Report
            </button>
          </form>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title">Notification Channels</div>
          <label style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
            <input
              type="checkbox"
              checked={prefs.in_app_enabled}
              onChange={(e) => handleSavePrefs({ ...prefs, in_app_enabled: e.target.checked })}
            />
            In-App Notifications
          </label>
          <label style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
            <input
              type="checkbox"
              checked={prefs.email_enabled}
              onChange={(e) => handleSavePrefs({ ...prefs, email_enabled: e.target.checked })}
            />
            Email Alerts (configurable stub)
          </label>
          <label style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
            <input
              type="checkbox"
              checked={prefs.sms_enabled}
              onChange={(e) => handleSavePrefs({ ...prefs, sms_enabled: e.target.checked })}
            />
            SMS Alerts (configurable stub)
          </label>
          <label style={{ display: 'flex', gap: 8 }}>
            <input
              type="checkbox"
              checked={prefs.push_enabled}
              onChange={(e) => handleSavePrefs({ ...prefs, push_enabled: e.target.checked })}
            />
            Push Notifications (configurable stub)
          </label>
        </div>

        <div className="card">
          <div className="card-title">Prepared Fraud Reports ({reports.length})</div>
          {reports.length === 0 ? (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.88rem' }}>No reports prepared yet.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Ref ID</th>
                    <th>Recipient</th>
                    <th>Amount</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {reports.map((r) => (
                    <tr key={r.id}>
                      <td>{r.transaction_ref_id}</td>
                      <td>{r.recipient_upi_id}</td>
                      <td>₹{r.amount.toLocaleString('en-IN')}</td>
                      <td>
                        <span className="badge badge-blue">{r.status}</span>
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
  );
};
