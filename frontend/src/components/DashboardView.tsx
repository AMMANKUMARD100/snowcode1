import React from 'react';
import {
  Wallet,
  Users,
  Smartphone,
  ShieldAlert,
  ArrowUpRight,
  CheckCircle2,
  Clock,
} from 'lucide-react';
import type { DashboardSummary } from '../types';

interface DashboardViewProps {
  data: DashboardSummary;
  onNavigate: (tab: 'dashboard' | 'profile' | 'recipients' | 'security' | 'gateway' | 'inbox' | 'scam' | 'alerts' | 'admin') => void;
}

export const DashboardView: React.FC<DashboardViewProps> = ({ data, onNavigate }) => {
  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Welcome back, {data.user.full_name}</h2>
          <p>Your KavachUPI identity, mock UPI balance, and security posture at a glance.</p>
        </div>
        <button className="btn btn-primary" onClick={() => onNavigate('gateway')}>
          <ArrowUpRight size={16} />
          Protected Pay
        </button>
      </div>

      {!data.user.has_demo_pin && (
        <div className="alert alert-info">
          <ShieldAlert size={18} style={{ flexShrink: 0, marginTop: 2 }} />
          <div>
            <strong>Demo Authorization PIN not configured:</strong> Set a 4–6 digit Demo
            Authorization PIN in{' '}
            <button
              type="button"
              onClick={() => onNavigate('security')}
              style={{
                background: 'none',
                border: 'none',
                color: 'var(--primary-dark)',
                fontWeight: 700,
                textDecoration: 'underline',
              }}
            >
              Security Settings
            </button>{' '}
            before authorizing simulated transactions.
          </div>
        </div>
      )}

      <div className="grid-3" style={{ marginBottom: 22 }}>
        <div className="stat-card">
          <div className="stat-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Wallet size={15} color="var(--primary-dark)" /> Mock UPI Balance
          </div>
          <div className="stat-value">₹{Number(data.total_balance).toLocaleString('en-IN')}</div>
          <div className="stat-sub">
            {data.primary_upi ? data.primary_upi.upi_id : 'No primary UPI'} ({data.upi_accounts_count}{' '}
            account{data.upi_accounts_count === 1 ? '' : 's'})
          </div>
        </div>

        <div className="stat-card">
          <div className="stat-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Users size={15} color="var(--primary-dark)" /> Saved Recipients
          </div>
          <div className="stat-value">{data.recipients_count}</div>
          <div className="stat-sub">{data.trusted_recipients_count} marked as trusted</div>
        </div>

        <div className="stat-card">
          <div className="stat-label" style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            <Smartphone size={15} color="var(--primary-dark)" /> Trusted Devices
          </div>
          <div className="stat-value">{data.trusted_devices_count}</div>
          <div className="stat-sub">
            Day Limit: ₹{Number(data.limit_config.daytime_limit).toLocaleString('en-IN')}
          </div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <div className="card-title" style={{ justifyContent: 'space-between' }}>
            <span>Recent Simulated Transactions</span>
            <button className="btn btn-secondary btn-sm" onClick={() => onNavigate('gateway')}>
              View All
            </button>
          </div>
          {data.recent_transactions.length === 0 ? (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.88rem' }}>
              No simulated transactions yet.
            </p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Recipient</th>
                    <th>Amount</th>
                    <th>Status</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recent_transactions.map((txn) => (
                    <tr key={txn.id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{txn.recipient_name}</div>
                        <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                          {txn.recipient_upi_id}
                        </div>
                        <div style={{ fontSize: '0.7rem', color: 'var(--primary-dark)', fontFamily: 'monospace' }}>
                          ID: {txn.id}
                        </div>
                      </td>
                      <td style={{ fontWeight: 600 }}>₹{Number(txn.amount).toLocaleString('en-IN')}</td>
                      <td>
                        <span className="badge badge-green">
                          <CheckCircle2 size={12} /> {txn.status}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="card-title" style={{ justifyContent: 'space-between' }}>
            <span>Recent Security Activity</span>
            <button className="btn btn-secondary btn-sm" onClick={() => onNavigate('security')}>
              Security Logs
            </button>
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {data.recent_activity.map((act) => (
              <div
                key={act.id}
                style={{
                  padding: '10px 12px',
                  borderRadius: 10,
                  background: 'var(--bg-page)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'flex-start',
                  gap: 10,
                }}
              >
                <div>
                  <div style={{ fontSize: '0.84rem', fontWeight: 600 }}>{act.event_type}</div>
                  <div style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                    {act.description}
                  </div>
                </div>
                <span
                  className={`badge ${act.status === 'success' ? 'badge-blue' : 'badge-amber'}`}
                  style={{ flexShrink: 0 }}
                >
                  <Clock size={11} /> {act.status}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
