import React, { useEffect, useState } from 'react';
import {
  KeyRound,
  SlidersHorizontal,
  Smartphone,
  ShieldAlert,
  Activity,
  Trash2,
  Lock,
} from 'lucide-react';
import { api } from '../api';
import type {
  SecurityActivityLog,
  TransactionLimitConfig,
  TrustedDevice,
  UserProfile,
  UserSession,
} from '../types';

interface SecurityViewProps {
  user: UserProfile;
  onUserRefresh: () => void;
}

export const SecurityView: React.FC<SecurityViewProps> = ({ user, onUserRefresh }) => {
  const [pin, setPin] = useState('');
  const [verifyPinInput, setVerifyPinInput] = useState('');
  const [limits, setLimits] = useState<TransactionLimitConfig | null>(null);
  const [dayLimit, setDayLimit] = useState('50000');
  const [nightLimit, setNightLimit] = useState('10000');
  const [dailyLimit, setDailyLimit] = useState('100000');
  const [singleLimit, setSingleLimit] = useState('20000');
  const [knownContactLimit, setKnownContactLimit] = useState('50000');
  const [unknownContactLimit, setUnknownContactLimit] = useState('10000');
  const [dayStart, setDayStart] = useState('6');
  const [dayEnd, setDayEnd] = useState('22');

  const [devices, setDevices] = useState<TrustedDevice[]>([]);
  const [newDeviceName, setNewDeviceName] = useState('');
  const [newDeviceType, setNewDeviceType] = useState('mobile');
  const [sessions, setSessions] = useState<UserSession[]>([]);
  const [activity, setActivity] = useState<SecurityActivityLog[]>([]);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [msg, setMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadAll = async () => {
    try {
      const [lim, devs, sess, act] = await Promise.all([
        api.getLimits(),
        api.listDevices(),
        api.listSessions(),
        api.getActivity(),
      ]);
      setLimits(lim);
      setDayLimit(String(lim.daytime_limit));
      setNightLimit(String(lim.nighttime_limit));
      setDailyLimit(String(lim.daily_limit ?? 100000));
      setSingleLimit(String(lim.max_single_transaction));
      setKnownContactLimit(String(lim.known_contact_limit ?? 50000));
      setUnknownContactLimit(String(lim.unknown_contact_limit ?? 10000));
      setDayStart(String(lim.daytime_start_hour));
      setDayEnd(String(lim.daytime_end_hour));
      setDevices(devs);
      setSessions(sess);
      setActivity(act);
    } catch {
      // handled silently
    }
  };

  useEffect(() => {
    loadAll();
  }, []);

  const handleSetPin = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await api.setDemoPin({ pin });
      setPin('');
      onUserRefresh();
      await loadAll();
      setMsg({ type: 'success', text: 'Demo Authorization PIN configured securely.' });
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to set PIN' });
    }
  };

  const handleVerifyPin = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      const res = await api.verifyDemoPin(verifyPinInput);
      setVerifyPinInput('');
      await loadAll();
      setMsg({ type: 'success', text: res.message });
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Verification failed' });
    }
  };

  const handleSaveLimits = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await api.updateLimits({
        daytime_limit: Number(dayLimit),
        nighttime_limit: Number(nightLimit),
        daily_limit: Number(dailyLimit),
        max_single_transaction: Number(singleLimit),
        known_contact_limit: Number(knownContactLimit),
        unknown_contact_limit: Number(unknownContactLimit),
        daytime_start_hour: Number(dayStart),
        daytime_end_hour: Number(dayEnd),
      });
      await loadAll();
      setMsg({ type: 'success', text: 'Transaction limits updated.' });
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to update limits' });
    }
  };

  const handleAddDevice = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await api.registerDevice({
        device_name: newDeviceName,
        device_type: newDeviceType,
        is_trusted: true,
      });
      setNewDeviceName('');
      await loadAll();
      setMsg({ type: 'success', text: 'Device registered.' });
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to add device' });
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await api.changePassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword('');
      setNewPassword('');
      await loadAll();
      setMsg({ type: 'success', text: 'Password updated successfully.' });
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Password change failed' });
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Security Settings &amp; Account Activity</h2>
          <p>Configure your Demo Authorization PIN, transaction limits, trusted devices, and sessions.</p>
        </div>
      </div>

      {msg && (
        <div className={`alert ${msg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {msg.text}
        </div>
      )}

      <div className="grid-2" style={{ marginBottom: 20 }}>
        <div className="card">
          <div className="card-title">
            <KeyRound size={18} color="var(--primary-dark)" /> Demo Authorization PIN
          </div>
          <div className="alert alert-info">
            <ShieldAlert size={17} style={{ flexShrink: 0, marginTop: 2 }} />
            <span>
              <strong>Separate from Real UPI:</strong> This 4–6 digit PIN is strictly for KavachUPI
              demo simulation. Never enter a real banking UPI PIN.
            </span>
          </div>
          <p style={{ fontSize: '0.84rem', color: 'var(--text-muted)', marginBottom: 12 }}>
            Status:{' '}
            <strong style={{ color: user.has_demo_pin ? 'var(--success)' : 'var(--warning)' }}>
              {user.has_demo_pin ? 'Configured' : 'Not Configured'}
            </strong>
          </p>
          <form onSubmit={handleSetPin} style={{ marginBottom: 14 }}>
            <div className="form-group">
              <label>{user.has_demo_pin ? 'Update Demo PIN (4–6 digits)' : 'Set Demo PIN (4–6 digits)'}</label>
              <input
                className="input"
                type="password"
                inputMode="numeric"
                maxLength={6}
                placeholder="e.g. 2468"
                value={pin}
                onChange={(e) => setPin(e.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary">
              {user.has_demo_pin ? 'Update Demo PIN' : 'Set Demo PIN'}
            </button>
          </form>

          {user.has_demo_pin && (
            <form onSubmit={handleVerifyPin} style={{ display: 'flex', gap: 8 }}>
              <input
                className="input"
                type="password"
                inputMode="numeric"
                maxLength={6}
                placeholder="Test Demo PIN"
                value={verifyPinInput}
                onChange={(e) => setVerifyPinInput(e.target.value)}
                required
              />
              <button type="submit" className="btn btn-secondary">
                Verify
              </button>
            </form>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <SlidersHorizontal size={18} color="var(--primary-dark)" /> Transaction Limits
          </div>
          {limits && (
            <form onSubmit={handleSaveLimits}>
              <div className="form-group">
                <label>Daytime Transaction Limit (₹)</label>
                <input
                  className="input"
                  type="number"
                  min="1"
                  value={dayLimit}
                  onChange={(e) => setDayLimit(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <label>Night-time Transaction Limit (₹)</label>
                <input
                  className="input"
                  type="number"
                  min="1"
                  value={nightLimit}
                  onChange={(e) => setNightLimit(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <label>Daily Transaction Ceiling (₹)</label>
                <input
                  className="input"
                  type="number"
                  min="1"
                  value={dailyLimit}
                  onChange={(e) => setDailyLimit(e.target.value)}
                  required
                />
              </div>
              <div className="form-group">
                <label>Maximum Single Transaction Amount (₹)</label>
                <input
                  className="input"
                  type="number"
                  min="1"
                  value={singleLimit}
                  onChange={(e) => setSingleLimit(e.target.value)}
                  required
                />
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div className="form-group">
                  <label>Known / Saved Contact Limit (₹)</label>
                  <input
                    className="input"
                    type="number"
                    min="1"
                    value={knownContactLimit}
                    onChange={(e) => setKnownContactLimit(e.target.value)}
                    required
                  />
                </div>
                <div className="form-group">
                  <label>Unknown Recipient Limit (₹)</label>
                  <input
                    className="input"
                    type="number"
                    min="1"
                    value={unknownContactLimit}
                    onChange={(e) => setUnknownContactLimit(e.target.value)}
                    required
                  />
                </div>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                <div className="form-group">
                  <label>Daytime Start Hour (0–23)</label>
                  <input
                    className="input"
                    type="number"
                    min="0"
                    max="23"
                    value={dayStart}
                    onChange={(e) => setDayStart(e.target.value)}
                  />
                </div>
                <div className="form-group">
                  <label>Daytime End Hour (0–23)</label>
                  <input
                    className="input"
                    type="number"
                    min="0"
                    max="23"
                    value={dayEnd}
                    onChange={(e) => setDayEnd(e.target.value)}
                  />
                </div>
              </div>
              <button type="submit" className="btn btn-primary">
                Save Transaction Limits
              </button>
            </form>
          )}
        </div>
      </div>

      <div className="grid-2" style={{ marginBottom: 20 }}>
        <div className="card">
          <div className="card-title">
            <Smartphone size={18} color="var(--primary-dark)" /> Trusted Devices ({devices.length})
          </div>
          <form onSubmit={handleAddDevice} style={{ display: 'flex', gap: 8, marginBottom: 14 }}>
            <input
              className="input"
              placeholder="Device name (e.g. Pixel 9)"
              value={newDeviceName}
              onChange={(e) => setNewDeviceName(e.target.value)}
              required
            />
            <select
              className="input"
              style={{ width: 120 }}
              value={newDeviceType}
              onChange={(e) => setNewDeviceType(e.target.value)}
            >
              <option value="mobile">Mobile</option>
              <option value="web">Web</option>
              <option value="tablet">Tablet</option>
            </select>
            <button type="submit" className="btn btn-primary btn-sm">
              Add
            </button>
          </form>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {devices.map((dev) => (
              <div
                key={dev.id}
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
                  <div style={{ fontWeight: 600, fontSize: '0.88rem' }}>
                    {dev.device_name}{' '}
                    <span className={`badge ${dev.is_trusted ? 'badge-green' : 'badge-amber'}`}>
                      {dev.is_trusted ? 'Trusted' : 'Untrusted'}
                    </span>
                  </div>
                  <div style={{ fontSize: '0.76rem', color: 'var(--text-muted)' }}>
                    {dev.device_type} • IP: {dev.ip_address || 'unknown'}
                  </div>
                </div>
                <div style={{ display: 'flex', gap: 6 }}>
                  <button
                    className="btn btn-secondary btn-sm"
                    onClick={async () => {
                      await api.toggleDeviceTrust(dev.id);
                      await loadAll();
                    }}
                  >
                    {dev.is_trusted ? 'Untrust' : 'Trust'}
                  </button>
                  <button
                    className="btn btn-danger btn-sm"
                    onClick={async () => {
                      await api.removeDevice(dev.id);
                      await loadAll();
                    }}
                  >
                    <Trash2 size={13} />
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="card">
          <div className="card-title">
            <Lock size={18} color="var(--primary-dark)" /> Password &amp; Active Sessions
          </div>
          <form onSubmit={handleChangePassword} style={{ marginBottom: 18 }}>
            <div className="form-group">
              <label>Current Password</label>
              <input
                className="input"
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label>New Password (min 8 chars)</label>
              <input
                className="input"
                type="password"
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary btn-sm">
              Update Password
            </button>
          </form>

          <div style={{ fontSize: '0.84rem', fontWeight: 600, marginBottom: 8 }}>
            Recent Sessions ({sessions.length})
          </div>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {sessions.slice(0, 4).map((s) => (
              <div
                key={s.id}
                style={{
                  padding: '8px 10px',
                  borderRadius: 8,
                  background: 'var(--bg-page)',
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  fontSize: '0.78rem',
                }}
              >
                <span>
                  {s.ip_address || 'unknown'} •{' '}
                  <strong style={{ color: s.is_revoked ? 'var(--danger)' : 'var(--success)' }}>
                    {s.is_revoked ? 'Revoked' : 'Active'}
                  </strong>
                </span>
                {!s.is_revoked && (
                  <button
                    className="btn btn-outline btn-sm"
                    onClick={async () => {
                      await api.revokeSession(s.id);
                      await loadAll();
                    }}
                  >
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      <div className="card">
        <div className="card-title">
          <Activity size={18} color="var(--primary-dark)" /> Security Activity Log
        </div>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Event</th>
                <th>Description</th>
                <th>IP Address</th>
                <th>Status</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              {activity.map((item) => (
                <tr key={item.id}>
                  <td style={{ fontWeight: 600 }}>{item.event_type}</td>
                  <td>{item.description}</td>
                  <td style={{ color: 'var(--text-muted)' }}>{item.ip_address || '—'}</td>
                  <td>
                    <span className={`badge ${item.status === 'success' ? 'badge-green' : 'badge-amber'}`}>
                      {item.status}
                    </span>
                  </td>
                  <td style={{ fontSize: '0.78rem', color: 'var(--text-muted)' }}>
                    {new Date(item.created_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
