export interface UserProfile {
  id: string;
  full_name: string;
  email: string;
  phone: string;
  has_demo_pin: boolean;
  demo_pin_updated_at?: string | null;
  is_active: boolean;
  is_frozen?: boolean;
  role?: string;
  created_at: string;
}

export interface AuthTokenResponse {
  access_token: string;
  token_type: string;
  expires_at: string;
  user: UserProfile;
}

export interface MockUpiAccount {
  id: string;
  upi_id: string;
  bank_name: string;
  account_number_masked: string;
  balance: string;
  is_primary: boolean;
  created_at: string;
}

export interface Recipient {
  id: string;
  name: string;
  upi_id: string;
  nickname?: string | null;
  is_trusted: boolean;
  trust_marked_at?: string | null;
  custom_limit?: string | null;
  notes?: string | null;
  created_at: string;
  updated_at: string;
}

export interface TransactionLimitConfig {
  id: string;
  daytime_limit: string;
  nighttime_limit: string;
  daily_limit?: string;
  max_single_transaction: string;
  known_contact_limit: string;
  unknown_contact_limit: string;
  daytime_start_hour: number;
  daytime_end_hour: number;
  updated_at: string;
}

export interface TrustedDevice {
  id: string;
  device_name: string;
  device_fingerprint: string;
  device_type: string;
  os_info?: string | null;
  browser_info?: string | null;
  ip_address?: string | null;
  is_trusted: boolean;
  last_seen_at: string;
  created_at: string;
}

export interface UserSession {
  id: string;
  device_id?: string | null;
  ip_address?: string | null;
  user_agent?: string | null;
  is_revoked: boolean;
  expires_at: string;
  created_at: string;
}

export interface Transaction {
  id: string;
  sender_upi_id: string;
  recipient_id?: string | null;
  recipient_upi_id: string;
  recipient_name: string;
  amount: string;
  note?: string | null;
  status: string;
  risk_score?: string | null;
  risk_flags?: string | null;
  pin_verified: boolean;
  created_at: string;
}

export interface SecurityActivityLog {
  id: string;
  event_type: string;
  description: string;
  ip_address?: string | null;
  device_info?: string | null;
  status: string;
  created_at: string;
}

export interface DashboardSummary {
  user: UserProfile;
  primary_upi?: MockUpiAccount | null;
  upi_accounts_count: number;
  total_balance: string;
  recipients_count: number;
  trusted_recipients_count: number;
  trusted_devices_count: number;
  recent_transactions: Transaction[];
  limit_config: TransactionLimitConfig;
  recent_activity: SecurityActivityLog[];
}
