export interface SystemStatus {
  version: string
  mode: 'running' | 'draining'
  started_at: string
  uptime_secs: number
  active_revision: number
  realms_count: number
  peers_count: number
  routes_count: number
  metrics: {
    active_calls: number
    total_calls: number
    active_registrations: number
    blocked_packets: number
  }
}

export type TopologyMode = 'ext_to_int' | 'ext_to_ext' | 'lan_only' | 'custom'

export interface RealmConfig {
  name: string
  description: string
  sip_bind: string
  sip_advertise?: string | null
  transports: string[]
  tls_bind?: string | null
  wss_bind?: string | null
  rtp_bind_ip: string
  rtp_advertise_ip?: string | null
  rtp_port_min: number
  rtp_port_max: number
  enabled: boolean
}

export interface RuntimeConfig {
  topology: TopologyMode
  realms: RealmConfig[]
  peers: Array<Record<string, unknown>>
  peer_groups: Array<Record<string, unknown>>
  routes: Array<Record<string, unknown>>
  registrar: Record<string, unknown>
  security: Record<string, unknown>
}

export interface ConfigEnvelope {
  revision: number
  config: RuntimeConfig
}

export interface RevisionSummary {
  revision: number
  note: string
  created_by: string
  created_at: string
}

export interface SipAccount {
  id: number
  username: string
  realm: string
  password: string
  display_name: string
  max_contacts: number
  enabled: boolean
  created_at: string
}

export interface SecurityBan {
  id: number
  ip: string
  reason: string
  expires_at?: string | null
  created_at: string
}

export interface ActiveCall {
  id: string
  call_id: string
  caller: string
  callee: string
  inbound_realm: string
  outbound_realm: string
  peer: string
  state: string
  media_mode: string
  started_at: string
  answered_at?: string | null
  duration_secs: number
  media: {
    leg_a_rx_packets: number
    leg_b_rx_packets: number
    leg_a_rx_bytes: number
    leg_b_rx_bytes: number
  }
}

export interface CdrRecord {
  id: number
  call_id: string
  caller: string
  callee: string
  inbound_realm: string
  outbound_realm: string
  started_at: string
  answered_at?: string | null
  ended_at: string
  duration_secs: number
  hangup_cause: string
}

export interface OnlineRegistration {
  id: string
  username: string
  realm: string
  contact_uri: string
  target_addr: string
  user_agent: string
  registered_at: string
  expires_at: string
  remaining_secs: number
}

export interface SipTraceEvent {
  seq: number
  timestamp: string
  timestamp_ms: number
  session_id: string
  leg: 'A' | 'B' | 'REG' | string
  direction: 'in' | 'out' | string
  realm: string
  call_id: string
  method_or_status: string
  from_user: string
  to_user: string
  peer_addr: string
  raw_message: string
}

export interface SipTraceSessionSummary {
  session_id: string
  kind: 'call' | 'register' | 'other'
  realm: string
  from_user: string
  to_user: string
  started_at: string
  last_at: string
  status: string
  event_count: number
  legs: string[]
}

export interface SipTraceSessionDetail {
  summary: SipTraceSessionSummary
  events: SipTraceEvent[]
}

export interface PeerHealth {
  name: string
  realm: string
  target: string
  online: boolean
  rtt_ms?: number | null
  consecutive_failures: number
  last_checked_at: string
}

export interface TlsCertInfo {
  name: string
  is_self_signed: boolean
  cert_pem_preview: string
  updated_at: string
}

const TOKEN_KEY = 'rustsbc_token'

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function setToken(token: string | null) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token)
  } else {
    localStorage.removeItem(TOKEN_KEY)
  }
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const token = getToken()
  const headers = new Headers(init.headers)
  if (!headers.has('Content-Type') && init.body) {
    headers.set('Content-Type', 'application/json')
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`)
  }
  const resp = await fetch(`/api/v1${path}`, { ...init, headers })
  if (resp.status === 401) {
    setToken(null)
    throw new Error('UNAUTHORIZED')
  }
  if (!resp.ok) {
    const data = await resp.json().catch(() => ({ error: resp.statusText }))
    throw new Error(data.error || resp.statusText)
  }
  const ct = resp.headers.get('content-type') || ''
  if (ct.includes('application/json')) {
    return (await resp.json()) as T
  }
  return (await resp.text()) as T
}

export const api = {
  login: (username: string, password: string) =>
    request<{ token: string; username: string; role: string }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  status: () => request<SystemStatus>('/status'),
  reload: () => request<{ reloaded: boolean; revision: number }>('/system/reload', { method: 'POST' }),
  drain: () => request<{ mode: string }>('/system/drain', { method: 'POST' }),
  resume: () => request<{ mode: string }>('/system/resume', { method: 'POST' }),
  getConfig: () => request<ConfigEnvelope>('/config'),
  putConfig: (config: RuntimeConfig, note: string) =>
    request<ConfigEnvelope>('/config', {
      method: 'PUT',
      body: JSON.stringify({ config, note }),
    }),
  applyPreset: (mode: TopologyMode, private_ip: string, public_ip?: string) =>
    request<ConfigEnvelope>('/config/apply-preset', {
      method: 'POST',
      body: JSON.stringify({ mode, private_ip, public_ip: public_ip || null }),
    }),
  listRevisions: () => request<RevisionSummary[]>('/config/revisions'),
  rollback: (revision: number) =>
    request<ConfigEnvelope>(`/config/rollback/${revision}`, { method: 'POST' }),
  exportToml: () => request<string>('/config/export'),
  listAccounts: () => request<SipAccount[]>('/accounts'),
  createAccount: (payload: {
    username: string
    realm: string
    password: string
    display_name: string
    max_contacts: number
  }) =>
    request<SipAccount>('/accounts', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteAccount: (id: number) => request(`/accounts/${id}`, { method: 'DELETE' }),
  listBans: () => request<SecurityBan[]>('/security/bans'),
  addBan: (ip: string, reason: string, ttl_secs?: number) =>
    request<SecurityBan>('/security/bans', {
      method: 'POST',
      body: JSON.stringify({ ip, reason, ttl_secs: ttl_secs || null }),
    }),
  removeBan: (id: number) => request(`/security/bans/${id}`, { method: 'DELETE' }),
  listCalls: () => request<ActiveCall[]>('/calls'),
  hangupCall: (id: string) => request(`/calls/${id}/hangup`, { method: 'POST' }),
  listCdrs: () => request<CdrRecord[]>('/cdrs'),
  listRegistrations: () => request<OnlineRegistration[]>('/registrations'),
  kickRegistration: (id: string) => request(`/registrations/${id}`, { method: 'DELETE' }),
  listTraces: (q = '') =>
    request<SipTraceEvent[]>(`/traces?limit=150${q ? `&q=${encodeURIComponent(q)}` : ''}`),
  listTraceSessions: (q = '', kind = 'all') =>
    request<SipTraceSessionSummary[]>(
      `/traces/sessions?limit=100${q ? `&q=${encodeURIComponent(q)}` : ''}${kind && kind !== 'all' ? `&kind=${encodeURIComponent(kind)}` : ''}`,
    ),
  getTraceSession: (sessionId: string) =>
    request<SipTraceSessionDetail>(`/traces/sessions/${encodeURIComponent(sessionId)}`),
  importToml: (toml: string, note: string) =>
    request<ConfigEnvelope>('/config/import', {
      method: 'POST',
      body: JSON.stringify({ toml, note }),
    }),
  testRoute: (payload: {
    inbound_realm: string
    source_ip?: string
    caller: string
    callee: string
  }) =>
    request<Record<string, unknown>>('/routes/test', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  listPeerHealth: () => request<PeerHealth[]>('/peers/status'),
  getCert: () => request<TlsCertInfo>('/certs'),
  putCert: (cert_pem: string, key_pem: string) =>
    request<TlsCertInfo>('/certs', {
      method: 'PUT',
      body: JSON.stringify({ cert_pem, key_pem }),
    }),
  regenerateCert: (sans: string[]) =>
    request<TlsCertInfo>('/certs/regenerate', {
      method: 'POST',
      body: JSON.stringify({ sans }),
    }),
}
