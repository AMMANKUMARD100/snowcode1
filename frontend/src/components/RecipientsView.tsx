import React, { useEffect, useState } from 'react';
import { UserPlus, Star, Trash2, Edit3, Check, X } from 'lucide-react';
import { api } from '../api';
import type { Recipient } from '../types';

export const RecipientsView: React.FC = () => {
  const [recipients, setRecipients] = useState<Recipient[]>([]);
  const [trustedOnly, setTrustedOnly] = useState(false);
  const [name, setName] = useState('');
  const [upiId, setUpiId] = useState('');
  const [nickname, setNickname] = useState('');
  const [customLimit, setCustomLimit] = useState('');
  const [isTrusted, setIsTrusted] = useState(false);
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [editNickname, setEditNickname] = useState('');
  const [editCustomLimit, setEditCustomLimit] = useState('');
  const [msg, setMsg] = useState<{ type: 'success' | 'error'; text: string } | null>(null);

  const loadRecipients = async () => {
    try {
      const list = await api.listRecipients(trustedOnly);
      setRecipients(list);
    } catch {
      // handled silently
    }
  };

  useEffect(() => {
    loadRecipients();
  }, [trustedOnly]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setMsg(null);
    try {
      await api.addRecipient({
        name,
        upi_id: upiId,
        nickname: nickname || undefined,
        is_trusted: isTrusted,
        custom_limit: customLimit ? Number(customLimit) : null,
      });
      setName('');
      setUpiId('');
      setNickname('');
      setCustomLimit('');
      setIsTrusted(false);
      setMsg({ type: 'success', text: 'Recipient saved.' });
      await loadRecipients();
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to add recipient' });
    }
  };

  const handleToggleTrust = async (id: string) => {
    try {
      await api.toggleTrustedRecipient(id);
      await loadRecipients();
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to update trust' });
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.deleteRecipient(id);
      setMsg({ type: 'success', text: 'Recipient removed.' });
      await loadRecipients();
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to delete' });
    }
  };

  const handleSaveEdit = async (id: string) => {
    try {
      await api.updateRecipient(id, {
        name: editName,
        nickname: editNickname,
        custom_limit: editCustomLimit ? Number(editCustomLimit) : null,
      });
      setEditingId(null);
      await loadRecipients();
    } catch (err: unknown) {
      setMsg({ type: 'error', text: err instanceof Error ? err.message : 'Failed to update' });
    }
  };

  return (
    <div>
      <div className="page-header">
        <div>
          <h2>Saved Recipients &amp; Trusted Contacts</h2>
          <p>Add, edit, remove, and mark frequently used UPI recipients as trusted.</p>
        </div>
        <button
          className={`btn ${trustedOnly ? 'btn-primary' : 'btn-outline'}`}
          onClick={() => setTrustedOnly(!trustedOnly)}
        >
          <Star size={15} />
          {trustedOnly ? 'Showing Trusted Only' : 'Filter: Trusted Only'}
        </button>
      </div>

      {msg && (
        <div className={`alert ${msg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {msg.text}
        </div>
      )}

      <div className="grid-2">
        <div className="card">
          <div className="card-title">
            <UserPlus size={18} color="var(--primary-dark)" /> Add New Recipient
          </div>
          <form onSubmit={handleAdd}>
            <div className="form-group">
              <label>Recipient Name</label>
              <input
                className="input"
                placeholder="Priya Sharma"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label>UPI ID</label>
              <input
                className="input"
                placeholder="priya@kavachupi"
                value={upiId}
                onChange={(e) => setUpiId(e.target.value)}
                required
              />
            </div>
            <div className="form-group">
              <label>Nickname (Optional)</label>
              <input
                className="input"
                placeholder="Sister / Rent / Groceries"
                value={nickname}
                onChange={(e) => setNickname(e.target.value)}
              />
            </div>
            <div className="form-group">
              <label>Custom Per-Contact Transaction Limit (₹, Optional)</label>
              <input
                className="input"
                type="number"
                min="1"
                placeholder="Uses global Known Contact limit if blank"
                value={customLimit}
                onChange={(e) => setCustomLimit(e.target.value)}
              />
            </div>
            <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 14, fontSize: '0.86rem' }}>
              <input
                type="checkbox"
                checked={isTrusted}
                onChange={(e) => setIsTrusted(e.target.checked)}
              />
              Mark as Trusted Recipient
            </label>
            <button type="submit" className="btn btn-primary">
              Save Recipient
            </button>
          </form>
        </div>

        <div className="card">
          <div className="card-title">Saved Recipients ({recipients.length})</div>
          {recipients.length === 0 ? (
            <p style={{ color: 'var(--text-muted)', fontSize: '0.88rem' }}>
              No recipients found. Add your first recipient on the left.
            </p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              {recipients.map((rec) => (
                <div
                  key={rec.id}
                  style={{
                    padding: 12,
                    borderRadius: 12,
                    border: '1px solid var(--border-light)',
                    background: rec.is_trusted ? 'var(--bg-page)' : '#ffffff',
                  }}
                >
                  {editingId === rec.id ? (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                      <input
                        className="input"
                        value={editName}
                        onChange={(e) => setEditName(e.target.value)}
                        placeholder="Name"
                      />
                      <input
                        className="input"
                        value={editNickname}
                        onChange={(e) => setEditNickname(e.target.value)}
                        placeholder="Nickname"
                      />
                      <input
                        className="input"
                        type="number"
                        min="1"
                        value={editCustomLimit}
                        onChange={(e) => setEditCustomLimit(e.target.value)}
                        placeholder="Custom Limit (₹, optional)"
                      />
                      <div style={{ display: 'flex', gap: 8 }}>
                        <button
                          className="btn btn-primary btn-sm"
                          onClick={() => handleSaveEdit(rec.id)}
                        >
                          <Check size={14} /> Save
                        </button>
                        <button
                          className="btn btn-outline btn-sm"
                          onClick={() => setEditingId(null)}
                        >
                          <X size={14} /> Cancel
                        </button>
                      </div>
                    </div>
                  ) : (
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <div>
                        <div style={{ fontWeight: 700, display: 'flex', alignItems: 'center', gap: 8 }}>
                          {rec.name}
                          {rec.is_trusted && (
                            <span className="badge badge-green">
                              <Star size={11} /> Trusted
                            </span>
                          )}
                        </div>
                        <div style={{ fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                          {rec.upi_id} {rec.nickname ? `• ${rec.nickname}` : ''}
                          {rec.custom_limit
                            ? ` • Limit: ₹${Number(rec.custom_limit).toLocaleString('en-IN')}`
                            : ' • Uses Known Contact limit'}
                        </div>
                      </div>
                      <div style={{ display: 'flex', gap: 6 }}>
                        <button
                          className="btn btn-secondary btn-sm"
                          onClick={() => handleToggleTrust(rec.id)}
                          title="Toggle Trusted"
                        >
                          <Star size={14} />
                        </button>
                        <button
                          className="btn btn-outline btn-sm"
                          onClick={() => {
                            setEditingId(rec.id);
                            setEditName(rec.name);
                            setEditNickname(rec.nickname || '');
                            setEditCustomLimit(rec.custom_limit ? String(rec.custom_limit) : '');
                          }}
                          title="Edit"
                        >
                          <Edit3 size={14} />
                        </button>
                        <button
                          className="btn btn-danger btn-sm"
                          onClick={() => handleDelete(rec.id)}
                          title="Delete"
                        >
                          <Trash2 size={14} />
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
