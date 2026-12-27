import type {
  AuthTokenResponse,
  DashboardSummary,
  MockUpiAccount,
  Recipient,
  SecurityActivityLog,
  Transaction,
  TransactionLimitConfig,
  TrustedDevice,
  UserProfile,
  UserSession,
} from './types';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '';

function getToken(): string | null {
  return localStorage.getItem('kavach_token');
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string>),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      if (typeof err.detail === 'string') {
        message = err.detail;
      } else if (Array.isArray(err.detail) && err.detail[0]?.msg) {
        message = err.detail[0].msg;
      }
    } catch {
      // ignore JSON parse error
    }
    throw new Error(message);
  }

  if (res.status === 204) {
    return {} as T;
  }
  return res.json() as Promise<T>;
}

export const api = {
  // Auth
  register: (body: {
    full_name: string;
    email: string;
    phone: string;
    password: string;
    device_name?: string;
  }) =>
    request<AuthTokenResponse>('/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  login: (body: { email: string; password: string; device_name?: string }) =>
    request<AuthTokenResponse>('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  logout: () => request<{ message: string }>('/api/v1/auth/logout', { method: 'POST' }),

  changePassword: (body: { current_password: string; new_password: string }) =>
    request<{ message: string }>('/api/v1/auth/change-password', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  listSessions: () => request<UserSession[]>('/api/v1/auth/sessions'),

  revokeSession: (sessionId: string) =>
    request<{ message: string }>(`/api/v1/auth/sessions/${sessionId}`, { method: 'DELETE' }),

  // Profile & Dashboard
  getDashboard: () => request<DashboardSummary>('/api/v1/profile/dashboard'),
  getProfile: () => request<UserProfile>('/api/v1/profile/me'),
  updateProfile: (body: { full_name?: string; phone?: string }) =>
    request<UserProfile>('/api/v1/profile/me', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),

  // Mock UPI Accounts
  listUpiAccounts: () => request<MockUpiAccount[]>('/api/v1/profile/upi-accounts'),
  createUpiAccount: (body: {
    upi_id: string;
    bank_name: string;
    initial_balance: number;
    is_primary: boolean;
  }) =>
    request<MockUpiAccount>('/api/v1/profile/upi-accounts', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  setPrimaryUpi: (accountId: string) =>
    request<MockUpiAccount>(`/api/v1/profile/upi-accounts/${accountId}/primary`, {
      method: 'PATCH',
    }),

  // Recipients
  listRecipients: (trustedOnly = false) =>
    request<Recipient[]>(`/api/v1/recipients?trusted_only=${trustedOnly}`),
  addRecipient: (body: {
    name: string;
    upi_id: string;
    nickname?: string;
    is_trusted: boolean;
    custom_limit?: number | null;
    notes?: string;
  }) =>
    request<Recipient>('/api/v1/recipients', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  updateRecipient: (
    id: string,
    body: {
      name?: string;
      upi_id?: string;
      nickname?: string;
      is_trusted?: boolean;
      custom_limit?: number | null;
      notes?: string;
    }
  ) =>
    request<Recipient>(`/api/v1/recipients/${id}`, {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  toggleTrustedRecipient: (id: string) =>
    request<Recipient>(`/api/v1/recipients/${id}/trust`, { method: 'PATCH' }),
  deleteRecipient: (id: string) =>
    request<{ message: string }>(`/api/v1/recipients/${id}`, { method: 'DELETE' }),

  // Security: Demo PIN, Limits, Devices, Activity
  setDemoPin: (body: { pin: string; current_password?: string }) =>
    request<{ has_demo_pin: boolean; demo_pin_updated_at?: string; disclaimer: string }>(
      '/api/v1/security/demo-pin',
      {
        method: 'POST',
        body: JSON.stringify(body),
      }
    ),
  verifyDemoPin: (pin: string) =>
    request<{ verified: boolean; message: string }>('/api/v1/security/demo-pin/verify', {
      method: 'POST',
      body: JSON.stringify({ pin }),
    }),
  getLimits: () => request<TransactionLimitConfig>('/api/v1/security/limits'),
  updateLimits: (body: {
    daytime_limit: number;
    nighttime_limit: number;
    daily_limit?: number;
    max_single_transaction: number;
    known_contact_limit: number;
    unknown_contact_limit: number;
    daytime_start_hour: number;
    daytime_end_hour: number;
  }) =>
    request<TransactionLimitConfig>('/api/v1/security/limits', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  listDevices: () => request<TrustedDevice[]>('/api/v1/security/devices'),
  registerDevice: (body: { device_name: string; device_type: string; is_trusted: boolean }) =>
    request<TrustedDevice>('/api/v1/security/devices', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  toggleDeviceTrust: (id: string) =>
    request<TrustedDevice>(`/api/v1/security/devices/${id}/trust`, { method: 'PATCH' }),
  removeDevice: (id: string) =>
    request<{ message: string }>(`/api/v1/security/devices/${id}`, { method: 'DELETE' }),
  getActivity: () => request<SecurityActivityLog[]>('/api/v1/security/activity'),

  // Transactions
  listTransactions: () => request<Transaction[]>('/api/v1/transactions'),
  simulateTransaction: (body: {
    recipient_upi_id: string;
    recipient_name?: string;
    amount: number;
    note?: string;
    demo_pin: string;
    sender_upi_id?: string;
  }) =>
    request<Transaction>('/api/v1/transactions/simulate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  // Module 4: Pretrained Hugging Face Kavach Scam Classifier (ONNX)
  getScamModelHealth: () =>
    request<{
      status: string;
      model_loaded: boolean;
      model_name: string;
      framework: string;
      decision_threshold: number;
      max_tokens: number;
      supported_languages_claimed: string[];
      load_time_ms?: number | null;
      load_error?: string | null;
    }>('/api/scam-detection/health'),
  analyzeScamMessage: (body: {
    message: string;
    channel?: 'sms' | 'whatsapp' | 'payment_request' | 'other';
  }) =>
    request<{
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
    }>('/api/scam-detection/analyze', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  getScamScanHistory: () =>
    request<
      {
        id: string;
        scam_probability: number;
        risk_classification: string;
        detected_categories: string[];
        recommended_action: string;
        created_at: string;
      }[]
    >('/api/scam-detection/history'),

  // Module 4: Scam & Device Threat Detection (legacy scan kept for compatibility)
  scanScamMessage: (message: string) =>
    request<{
      scam_probability: number;
      ml_probability: number;
      rule_score: number;
      risk_classification: string;
      suspicious_phrases: string[];
      detected_categories: { category: string; label: string; explanation: string }[];
      explanation: string;
      recommended_action: string;
      redacted_preview: string;
      privacy_note: string;
    }>('/api/v1/threats/scan-message', {
      method: 'POST',
      body: JSON.stringify({ message }),
    }),
  getThreatSignals: () =>
    request<{
      on_active_call: boolean;
      screen_sharing_active: boolean;
      unexpected_otp_alert: boolean;
      recent_scam_message_warning: boolean;
      sideloaded_app_risk: boolean;
      accessibility_abuse_risk: boolean;
      sms_permission_risk: boolean;
      remote_control_risk: boolean;
      active_risk_boost: number;
      warnings: string[];
      platform_limitations: string;
    }>('/api/v1/threats/signals'),
  updateThreatSignals: (body: Record<string, boolean | string>) =>
    request<{
      on_active_call: boolean;
      screen_sharing_active: boolean;
      unexpected_otp_alert: boolean;
      recent_scam_message_warning: boolean;
      sideloaded_app_risk: boolean;
      accessibility_abuse_risk: boolean;
      sms_permission_risk: boolean;
      remote_control_risk: boolean;
      active_risk_boost: number;
      warnings: string[];
      platform_limitations: string;
    }>('/api/v1/threats/signals', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  getTrainingScenarios: () =>
    request<{ id: string; sender: string; channel: string; message: string }[]>(
      '/api/v1/threats/training/scenarios'
    ),
  submitTrainingAnswer: (body: { scenario_id: string; user_marked_suspicious: boolean }) =>
    request<{
      scenario_id: string;
      correct: boolean;
      actual_is_suspicious: boolean;
      score: number;
      expected_indicators: string[];
      explanation: string;
    }>('/api/v1/threats/training/submit', {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  // Module 5: Alerts, Recovery, Golden Hour & Admin
  listAlerts: () =>
    request<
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
    >('/api/v1/alerts'),
  markAlertRead: (id: string) =>
    request<{ id: string; is_read: boolean }>(`/api/v1/alerts/${id}/read`, { method: 'PATCH' }),
  cancelSecuredTxn: (txnId: string) =>
    request<{ id: string; state: string }>(`/api/v1/tx-security/${txnId}/cancel`, {
      method: 'POST',
    }),
  getNotificationPrefs: () =>
    request<{
      in_app_enabled: boolean;
      email_enabled: boolean;
      sms_enabled: boolean;
      push_enabled: boolean;
    }>('/api/v1/alerts/preferences'),
  updateNotificationPrefs: (body: {
    in_app_enabled: boolean;
    email_enabled: boolean;
    sms_enabled: boolean;
    push_enabled: boolean;
  }) =>
    request('/api/v1/alerts/preferences', {
      method: 'PUT',
      body: JSON.stringify(body),
    }),
  toggleAccountFreeze: (freeze: boolean, reason?: string) =>
    request<{ is_frozen: boolean; message: string }>('/api/v1/recovery/freeze', {
      method: 'POST',
      body: JSON.stringify({ freeze, reason }),
    }),
  createFraudReport: (body: {
    transaction_ref_id: string;
    recipient_upi_id: string;
    recipient_name: string;
    amount: number;
    transaction_timestamp: string;
    description: string;
    user_approved: boolean;
  }) =>
    request<{
      id: string;
      status: string;
      portal_url: string;
      helpline: string;
      instructions: string;
    }>('/api/v1/recovery/report', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  listFraudReports: () =>
    request<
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
    >('/api/v1/recovery/reports'),
  getAdminDashboard: () =>
    request<{
      total_users: number;
      total_transactions: number;
      safe_transactions: number;
      suspicious_transactions: number;
      total_alerts: number;
      total_reports: number;
      risk_distribution: Record<string, number>;
      daily_activity: { date: string; count: number }[];
      alerts_over_time: { date: string; count: number }[];
      detection_metrics: Record<string, number>;
      suspicious_transactions_list: {
        id: string;
        recipient_upi_id: string;
        amount: number;
        state: string;
        risk_score: number;
        risk_category: string;
        created_at: string;
      }[];
      fraud_reports: {
        id: string;
        transaction_ref_id: string;
        recipient_upi_id: string;
        amount: number;
        status: string;
        created_at: string;
      }[];
      audit_logs: {
        id: string;
        event_type: string;
        description: string;
        status: string;
        created_at: string;
      }[];
    }>('/api/v1/admin/dashboard'),

  // Protected Payment Gateway, Recipient Lookup, Bill Verification & Admin Resolution
  getGatewayLimitStatus: () =>
    request<{
      server_local_time: string;
      server_local_hour: number;
      window: 'daytime' | 'night-time';
      active_limit: number;
      daytime_limit: number;
      nighttime_limit: number;
      daytime_start_hour: number;
      daytime_end_hour: number;
      max_single_transaction: number;
      daily_limit: number;
      used_today: number;
    }>('/api/v1/gateway/limit-status'),
  getGatewaySavedContacts: () =>
    request<
      {
        id: string;
        saved_label: string;
        nickname?: string | null;
        upi_id: string;
        is_trusted: boolean;
        custom_limit?: number | null;
        is_registered: boolean;
        verified_name?: string | null;
        phone?: string | null;
        masked_phone?: string | null;
      }[]
    >('/api/v1/gateway/saved-contacts'),
  lookupRecipient: (phone: string) =>
    request<{
      registered: boolean;
      message: string;
      recipient_id?: string | null;
      verified_name?: string | null;
      masked_phone?: string | null;
      upi_id?: string | null;
      is_saved_contact: boolean;
      is_trusted_contact: boolean;
      custom_limit?: number | null;
      fast_track_eligible_up_to?: number | null;
    }>(`/api/v1/gateway/lookup?phone=${encodeURIComponent(phone)}`),
  initiateGatewayPayment: (body: {
    recipient_phone: string;
    amount: number;
    demo_pin: string;
    idempotency_key: string;
    note?: string;
    payment_type?: 'STANDARD' | 'BILL_PAYMENT';
    bill_document_id?: string;
  }) =>
    request<any>('/api/v1/gateway/payments/initiate', {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  listSentGatewayPayments: () => request<any[]>('/api/v1/gateway/payments/sent'),
  listReceivedGatewayPayments: () => request<any[]>('/api/v1/gateway/payments/received'),
  releaseDueGatewayPayments: () =>
    request<{ released_count: number; released: any[] }>('/api/v1/gateway/payments/release-due', {
      method: 'POST',
    }),
  fileGatewayComplaint: (
    paymentId: string,
    body: { category: string; description: string; evidence_note?: string }
  ) =>
    request<any>(`/api/v1/gateway/payments/${paymentId}/complaint`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
  verifyBillUpload: async (formData: FormData) => {
    const token = getToken();
    const res = await fetch(`${API_BASE}/api/v1/gateway/bills/verify`, {
      method: 'POST',
      headers: token ? { Authorization: `Bearer ${token}` } : {},
      body: formData,
    });
    if (!res.ok) {
      let message = `Bill upload failed (${res.status})`;
      try {
        const err = await res.json();
        if (typeof err.detail === 'string') message = err.detail;
      } catch {
        // ignore
      }
      throw new Error(message);
    }
    return res.json();
  },
  listBills: () => request<any[]>('/api/v1/gateway/bills'),
  getAdminGatewayOverview: () => request<any>('/api/v1/admin/gateway/overview'),
  resolveGatewayComplaint: (
    complaintId: string,
    body: { decision: 'VERIFY_AND_REVERSE' | 'REJECT_AND_RESUME'; resolution_note: string }
  ) =>
    request<any>(`/api/v1/admin/gateway/complaints/${complaintId}/resolve`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
};
