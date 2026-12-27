import React, { useEffect, useState } from 'react';
import { Send, CheckCircle2, History, Copy, Check } from 'lucide-react';
import { api } from '../api';
import type { Recipient, Transaction } from '../types';

export const TransactionsView: React.FC = () => {
  const [transactions, setTransactions] = useState<Transaction[]>([]);
  const [recipients, setRecipients] = useState<Recipient[]>([]);
  const [recipientUpi, setRecipientUpi] = useState('');
  const [recipientName, setRecipientName] = useState('');
  const [amount, setAmount] = useState('');
  const [note, setNote] = useState('');
  const [demoPin, setDemoPin] = useState('');
  const [msg, setMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);
  const [loading, setLoading] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const handleCopyId = async (id: string) => {
    try {
      await navigator.clipboard.writeText(id);
      setCopiedId(id);
      setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
    } catch {
      // clipboard unavailable
    }
  };

  const loadData = async () => {
    try {
      const [txns, recs] = await Promise.all([api.listTransactions(), api.listRecipients()]);
      setTransactions(txns);
      setRecipients(recs);
    } catch {
      // handled silently
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleSimulate = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    setLoading(true);
    try {
      const created = await api.simulateTransaction({
        recipient_upi_id: recipientUpi,
        recipient_name: recipientName || undefined,
        amount: Number(amount),
        note: note || undefined,
        demo_pin: demoPin,
      });
      setAmount('');
      setNote('');
      setDemoPin('');
      setMsg({
        type: 'success',
        text: `Simulated transaction completed! Transaction ID: ${created.id}`,
      });
      await loadData();
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Transaction failed' });
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Simulated Transactions &amp; History</h2>
          <p>Authorize demo payments using your Demo Authorization PIN and configured limits.</p>
        </div>
      </div>

      {msg && (
        <div className={`alert ${msg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {msg.text}
        </div>
      )}

      <div className="grid-2" style={{ marginBottom: 22 }}>
        <div className="card">
          <div className="card-title">
            <Send size={18} color="var(--primary-dark)" /> Simulate UPI Payment
          </div>
          {recipients.length > 0 && (
            <div className="form-group">
              <label>Quick Select Saved Recipient</label>
              <select
                className="input"
                value=""
                onChange={(e) => {
                  const found = recipients.find((r) => r.id === e.target.value);
                  if (found) {
                    setRecipientUpi(found.upi_id);
                    setRecipientName(found.name);
                  }
                }}
              >
                <option value="">-- Choose a saved recipient --</option>
                {recipients.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name} ({r.upi_id}) {r.is_trusted ? '★ Trusted' : ''}
                  </option>
                ))}
              </select>
            </div>
          )}

          <form onSubmit={handleSimulate}>
            <div className="form-group">
              <label>Recipient UPI ID</label>
              <input
                className="input"
                placeholder="priya@kavachupi"
                value={recipientUpi}
                onChange={(e) => setRecipientUpi(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label>Recipient Name (Optional)</label>
              <input
                className="input"
                placeholder="Priya Sharma"
                value={recipientName}
                onChange={(e) => setRecipientName(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label>Amount (₹)</label>
              <input
                className="input"
                type="number"
                min="1"
                step="0.01"
                placeholder="500"
                value={amount}
                onChange={(e) => setAmount(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label>Note (Optional)</label>
              <input
                className="input"
                placeholder="Dinner split"
                value={note}
                onChange={(e) => setNote(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label>Demo Authorization PIN (Not a real banking UPI PIN)</label>
              <input
                className="input"
                type="password"
                inputMode="numeric"
                maxLength={6}
                placeholder="Enter 4-6 digit Demo PIN"
                value={demoPin}
                onChange={(e) => setDemoPin(e.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={loading}>
              {loading ? 'Authorizing...' : 'Authorize & Simulate Payment'}
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-title">
            <History size={18} color="var(--primary-dark)" /> Transaction History ({transactions.length})
          </div>
          {transactions.length === 0 ? (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.88rem' }}>
              No transactions recorded yet.
            </p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Transaction ID</th>
                    <th>Recipient</th>
                    <th>Amount</th>
                    <th>Status</th>
                    <th>Date</th>
                  </tr>
                </thead>
                <tbody>
                  {transactions.map((txn) => (
                    <tr key={txn.id}>
                      <td>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
                          <code
                            style={{
                              fontSize: '0.74rem',
                              background: 'var(--bg-subtle)',
                              padding: '2px 6px',
                              borderRadius: 6,
                              color: 'var(--primary-dark)',
                            }}
                            title={txn.id}
                          >
                            {txn.id.slice(0, 8)}...
                          </code>
                          <button
                            type="button"
                            className="btn btn-outline btn-sm"
                            style={{ padding: '2px 6px' }}
                            onClick={() => handleCopyId(txn.id)}
                            title="Copy full Transaction ID"
                          >
                            {copiedId === txn.id ? <Check size={12} color="var(--success)" /> : <Copy size={12} />}
                          </button>
                        </div>
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{txn.recipient_name}</div>
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                          {txn.recipient_upi_id}
                        </div>
                      </td>
                      <td style={{ fontWeight: 700 }}>₹{Number(txn.amount).toLocaleString('en-IN')}</td>
                      <td>
                        <span className="badge badge-green">
                          <CheckCircle2 size={12} /> {txn.status}
                        </span>
                      </td>
                      <td style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                        {new Date(txn.created_at).toLocaleString()}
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
