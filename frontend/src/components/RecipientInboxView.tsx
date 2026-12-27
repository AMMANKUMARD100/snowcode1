import React, { useEffect, useRef, useState } from 'react';
import { Inbox, Clock, CheckCircle2, AlertTriangle } from 'lucide-react';
import { api } from '../api';

interface RecipientInboxViewProps {
  liveTick: number;
}

function formatCountdown(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds));
  const hrs = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  return `${String(hrs).padStart(2, '0')}:${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}

export const RecipientInboxView: React.FC<RecipientInboxViewProps> = ({ liveTick }) => {
  const [incoming, setIncoming] = useState<any[]>([]);
  const [nowMs, setNowMs] = useState(Date.now());
  const releasingRef = useRef(false);

  const load = async () => {
    try {
      const list = await api.listReceivedGatewayPayments();
      setIncoming(list);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    load();
  }, [liveTick]);

  useEffect(() => {
    const id = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(id);
  }, []);

  useEffect(() => {
    const hasDue = incoming.some(
      (p) =>
        p.status === 'PENDING_RELEASE' &&
        p.release_at &&
        new Date(p.release_at).getTime() <= nowMs
    );
    if (!hasDue || releasingRef.current) return;
    releasingRef.current = true;
    api
      .releaseDueGatewayPayments()
      .then(() => load())
      .catch(() => {})
      .finally(() => {
        releasingRef.current = false;
      });
  }, [nowMs, incoming]);

  const pending = incoming.filter((p) => p.status === 'PENDING_RELEASE');
  const frozen = incoming.filter((p) => p.status === 'COMPLAINT_PENDING');
  const released = incoming.filter((p) => p.status === 'COMPLETED');

  const remSeconds = (p: any) =>
    p.release_at ? Math.max(0, Math.floor((new Date(p.release_at).getTime() - nowMs) / 1000)) : 0;

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Recipient Incoming Payments Dashboard</h2>
          <p>Live tracking of incoming pending, released, and complaint-frozen protected payments.</p>
        </div>
      </div>

      <div className="grid-3" style={{ marginBottom: 20 }}>
        <div className="stat-card">
          <div className="stat-label"><Clock size={14} /> Incoming Pending</div>
          <div className="stat-value">{pending.length}</div>
          <div className="stat-sub">Awaiting 60-min release</div>
        </div>
        <div className="stat-card">
          <div className="stat-label"><CheckCircle2 size={14} /> Released Payments</div>
          <div className="stat-value">{released.length}</div>
          <div className="stat-sub">Credited to available balance</div>
        </div>
        <div className="stat-card">
          <div className="stat-label"><AlertTriangle size={14} /> Frozen / Disputed</div>
          <div className="stat-value">{frozen.length}</div>
          <div className="stat-sub">Complaint investigation active</div>
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <Inbox size={18} color="var(--primary-dark)" /> Incoming Protected Payments ({incoming.length})
        </div>
        {incoming.length === 0 ? (
          <p style={{ color: 'var(--text-muted)', fontSize: '0.88rem' }}>
            No incoming gateway payments yet.
          </p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Transaction ID</th>
                  <th>Amount</th>
                  <th>Status</th>
                  <th>Release / Complaint</th>
                </tr>
              </thead>
              <tbody>
                {incoming.map((p) => (
                  <tr key={p.id}>
                    <td><code>{p.id.slice(0, 12)}...</code></td>
                    <td style={{ fontWeight: 700 }}>₹{p.amount.toLocaleString('en-IN')}</td>
                    <td>
                      <span
                        className={`badge ${
                          p.status === 'COMPLETED'
                            ? 'badge-green'
                            : p.status === 'COMPLAINT_PENDING' || p.status === 'REVERSED'
                            ? 'badge-red'
                            : 'badge-amber'
                        }`}
                      >
                        {p.status}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.82rem' }}>
                      {p.status === 'PENDING_RELEASE' ? (
                        <span
                          style={{
                            fontFamily: 'monospace',
                            fontWeight: 700,
                            color: 'var(--primary-dark)',
                            background: 'var(--primary-soft)',
                            padding: '3px 8px',
                            borderRadius: 6,
                          }}
                        >
                          {formatCountdown(remSeconds(p))}
                        </span>
                      ) : p.status === 'COMPLAINT_PENDING'
                        ? 'Frozen — complaint under admin review'
                        : p.status === 'REVERSED'
                        ? 'Reversed to sender after verified complaint'
                        : 'Amount transferred successfully'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
