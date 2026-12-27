import React, { useEffect, useState } from 'react';
import { UserCheck, PlusCircle, Star, Building2 } from 'lucide-react';
import { api } from '../api';
import type { MockUpiAccount, UserProfile } from '../types';

interface ProfileViewProps {
  user: UserProfile;
  onProfileUpdated: (user: UserProfile) => void;
}

export const ProfileView: React.FC<ProfileViewProps> = ({ user, onProfileUpdated }) => {
  const [fullName, setFullName] = useState(user.full_name);
  const [phone, setPhone] = useState(user.phone);
  const [accounts, setAccounts] = useState<MockUpiAccount[]>([]);
  const [newUpiId, setNewUpiId] = useState('');
  const [bankName, setBankName] = useState('Kavach Demo Bank');
  const [initialBalance, setInitialBalance] = useState('15000');
  const [isPrimary, setIsPrimary] = useState(false);
  const [msg, setMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadAccounts = async () => {
    try {
      const list = await api.listUpiAccounts();
      setAccounts(list);
    } catch {
      // handled silently
    }
  };

  useEffect(() => {
    loadAccounts();
  }, []);

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      const updated = await api.updateProfile({ full_name: fullName, phone });
      onProfileUpdated(updated);
      setMsg({ type: 'success', text: 'Profile updated successfully.' });
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Update failed' });
    }
  };

  const handleCreateUpi = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await api.createUpiAccount({
        upi_id: newUpiId,
        bank_name: bankName,
        initial_balance: Number(initialBalance),
        is_primary: isPrimary,
      });
      setNewUpiId('');
      setMsg({ type: 'success', text: 'Mock UPI account created.' });
      await loadAccounts();
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Creation failed' });
    }
  };

  const handleSetPrimary = async (id: string) => {
    try {
      await api.setPrimaryUpi(id);
      await loadAccounts();
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to update' });
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>User Profile &amp; Mock UPI Accounts</h2>
          <p>Manage your identity details and simulated UPI accounts for demonstration.</p>
        </div>
      </div>

      {msg && (
        <div className={`alert ${msg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {msg.text}
        </div>
      )}

      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <UserCheck size={18} color="var(--primary-dark)" /> Identity Information
          </div>
          <form onSubmit={handleProfileSave}>
            <div className="form-group">
              <label>Full Name</label>
              <input
                className="input"
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label>Email Address (Read-only)</label>
              <input className="input" value={user.email} disabled />
            </div>
            <div className="form-group">
              <label>Phone Number</label>
              <input
                className="input"
                value={phone}
                onChange={(e) => setPhone(e.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary">
              Save Profile Changes
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-title">
            <PlusCircle size={18} color="var(--primary-dark)" /> Create Mock UPI Account
          </div>
          <form onSubmit={handleCreateUpi}>
            <div className="form-group">
              <label>Mock UPI ID</label>
              <input
                className="input"
                placeholder="arjun.work@kavachupi"
                value={newUpiId}
                onChange={(e) => setNewUpiId(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label>Demo Bank Name</label>
              <input
                className="input"
                value={bankName}
                onChange={(e) => setBankName(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label>Initial Mock Balance (₹)</label>
              <input
                className="input"
                type="number"
                min="0"
                max="1000000"
                value={initialBalance}
                onChange={(e) => setInitialBalance(e.target.value)}
                required
              />
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14, fontSize: '0.86rem' }}>
              <input
                type="checkbox"
                checked={isPrimary}
                onChange={(e) => setIsPrimary(e.target.checked)}
              />
              Set as primary mock UPI account
            </label>
            <button type="submit" className="btn btn-primary">
              Create Mock UPI Account
            </button>
          </form>
        </div>
      </div>

      <div className="card" style={{ marginTop: 20 }}>
        <div className="card-title">
          <Building2 size={18} color="var(--primary-dark)" /> Your Mock UPI Accounts
        </div>
        <div className="grid-3">
          {accounts.map((acc) => (
            <div
              key={acc.id}
              style={{
                border: acc.is_primary ? '2px solid var(--primary)' : '1px solid var(--border-light)',
                borderRadius: 12,
                padding: 16,
                background: acc.is_primary ? 'var(--bg-page)' : '#ffffff',
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                <span style={{ fontWeight: 700, fontSize: '0.95rem' }}>{acc.upi_id}</span>
                {acc.is_primary && (
                  <span className="badge badge-blue">
                    <Star size={11} /> Primary
                  </span>
                )}
              </div>
              <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                {acc.bank_name} • {acc.account_number_masked}
              </div>
              <div style={{ fontSize: '1.25rem', fontWeight: 700, marginTop: 10 }}>
                ₹{Number(acc.balance).toLocaleString('en-IN')}
              </div>
              {!acc.is_primary && (
                <button
                  className="btn btn-secondary btn-sm"
                  style={{ marginTop: 10 }}
                  onClick={() => handleSetPrimary(acc.id)}
                >
                  Make Primary
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
