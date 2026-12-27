import React, { useEffect, useState } from 'react';
import { BarChart3, ShieldCheck, AlertTriangle, Users } from 'lucide-react';
import { api } from '../api';

export const AdminDashboardView: React.FC = () => {
  const [data, setData] = useState<Awaited<ReturnType<typeof api.getAdminDashboard>> | null>(null);
  const [gwOverview, setGwOverview] = useState<any | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const loadAll = async () => {
    try {
      const [dash, gw] = await Promise.all([
        api.getAdminDashboard(),
        api.getAdminGatewayOverview(),
      ]);
      setData(dash);
      setGwOverview(gw);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Access denied');
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleResolve = async (
    complaintId: string,
    decision: 'VERIFY_AND_REVERSE' | 'REJECT_AND_RESUME'
  ) => {
    setActionMsg(null);
    const note =
      decision === 'VERIFY_AND_REVERSE'
        ? 'Verified fraud complaint; simulated reversal authorized.'
        : 'Complaint rejected after review; scheduled release resumed.';
    try {
      await api.resolveGatewayComplaint(complaintId, { decision, resolution_note: note });
      setActionMsg(`Complaint resolved: ${decision}`);
      await loadAll();
    } catch (err: unknown) {
      setActionMsg(err instanceof Error ? err.message : 'Resolution failed');
    }
  };

  if (error) {
    return (
      <div className="card">
        <div className="card-title">Admin Monitoring Dashboard</div>
        <div className="alert alert-error" style={{ marginBottom: 0 }}>
          {error} (Role-based access control: admin privileges required. Admins never view passwords, PINs, or OTPs.)
        </div>
      </div>
    );
  }

  if (!data) return <div className="card">Loading admin analytics...</div>;

  const maxRiskCount = Math.max(1, ...Object.values(data.risk_distribution));

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Admin Monitoring Dashboard</h2>
          <p>System-wide transaction risk, alerts, model metrics, and audit logs (zero access to passwords/PINs/OTPs).</p>
        </div>
      </div>

      <div className="grid-3" style={{ marginBottom: 20 }}>
        <div className="stat-card">
          <div className="stat-label">
            <Users size={14} /> Total Users
          </div>
          <div className="stat-value">{data.total_users}</div>
          <div className="stat-sub">{data.total_transactions} secured txns</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">
            <ShieldCheck size={14} /> Safe Transactions
          </div>
          <div className="stat-value">{data.safe_transactions}</div>
          <div className="stat-sub">{data.suspicious_transactions} suspicious</div>
        </div>
        <div className="stat-card">
          <div className="stat-label">
            <AlertTriangle size={14} /> Fraud Alerts &amp; Reports
          </div>
          <div className="stat-value">{data.total_alerts}</div>
          <div className="stat-sub">{data.total_reports} user fraud reports</div>
        </div>
      </div>

      <div className="grid-2" style={{ marginBottom: 20 }}>
        <div className="card">
          <div className="card-title">
            <BarChart3 size={18} color="var(--primary-dark)" /> Risk Category Distribution
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {Object.entries(data.risk_distribution).map(([cat, count]) => (
              <div key={cat}>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.84rem', marginBottom: 4 }}>
                  <span>{cat}</span>
                  <strong>{count}</strong>
                </div>
                <div style={{ height: 10, borderRadius: 99, background: 'var(--bg-subtle)', overflow: 'hidden' }}>
                  <div
                    style={{
                      height: '100%',
                      width: `${Math.round((count / maxRiskCount) * 100)}%`,
                      background:
                        cat === 'Critical'
                          ? 'var(--danger)'
                          : cat === 'High'
                          ? 'var(--warning)'
                          : cat === 'Medium'
                          ? '#38bdf8'
                          : 'var(--success)',
                    }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <div className="card-title">Detection Performance Metrics</div>
          <div className="table-wrap">
            <table>
              <tbody>
                {Object.entries(data.detection_metrics).map(([k, v]) => (
                  <tr key={k}>
                    <td style={{ textTransform: 'capitalize' }}>{k.replace(/_/g, ' ')}</td>
                    <td style={{ fontWeight: 700, textAlign: 'right' }}>{v}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 20 }}>
        <div className="card-title">Recent Audit Logs ({data.audit_logs.length})</div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Event</th>
                <th>Description</th>
                <th>Status</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              {data.audit_logs.slice(0, 15).map((log) => (
                <tr key={log.id}>
                  <td style={{ fontWeight: 600 }}>{log.event_type}</td>
                  <td>{log.description}</td>
                  <td>
                    <span className={`badge ${log.status === 'success' ? 'badge-green' : 'badge-amber'}`}>
                      {log.status}
                    </span>
                  </td>
                  <td style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                    {new Date(log.created_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {actionMsg && <div className="alert alert-info">{actionMsg}</div>}

      {gwOverview && (
        <div className="grid-2">
          <div className="card">
            <div className="card-title">
              Gateway Complaints &amp; Investigations ({gwOverview.complaints.length})
            </div>
            {gwOverview.complaints.length === 0 ? (
              <p style={{ color: 'var(--text-muted)', fontSize: '0.86rem' }}>No complaints filed.</p>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {gwOverview.complaints.map((c: any) => (
                  <div
                    key={c.id}
                    style={{
                      padding: 10,
                      borderRadius: 10,
                      border: '1px solid var(--border-light)',
                      background: 'var(--bg-page)',
                    }}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 4 }}>
                      <strong>{c.category}</strong>
                      <span className="badge badge-amber">{c.status}</span>
                    </div>
                    <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', marginBottom: 8 }}>
                      {c.description}
                    </div>
                    {c.status === 'COMPLAINT_PENDING' && (
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button
                          className="btn btn-danger btn-sm"
                          onClick={() => handleResolve(c.id, 'VERIFY_AND_REVERSE')}
                        >
                          Verify &amp; Reverse
                        </button>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleResolve(c.id, 'REJECT_AND_RESUME')}
                        >
                          Reject &amp; Resume
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="card">
            <div className="card-title">
              Pending Gateway &amp; Bill Verifications ({gwOverview.pending_payments.length} pending /{' '}
              {gwOverview.bill_verifications.length} bills)
            </div>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Type</th>
                    <th>Detail</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {gwOverview.pending_payments.map((p: any) => (
                    <tr key={p.id}>
                      <td>Gateway</td>
                      <td>
                        ₹{p.amount.toLocaleString('en-IN')} → {p.recipient_verified_name}
                      </td>
                      <td>
                        <span className="badge badge-amber">{p.status}</span>
                      </td>
                    </tr>
                  ))}
                  {gwOverview.bill_verifications.slice(0, 6).map((b: any) => (
                    <tr key={b.id}>
                      <td>Bill</td>
                      <td>
                        {b.business_name || b.filename} ({b.gstin || 'No GSTIN'})
                      </td>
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
        </div>
      )}
    </div>
  );
};
