import { FormEvent, useCallback, useEffect, useState } from 'react'
import {
  Activity,
  Download,
  History,
  LogOut,
  Network,
  PauseCircle,
  PhoneCall,
  PhoneOff,
  PlayCircle,
  Radio,
  RefreshCw,
  Shield,
  Sliders,
  Trash2,
  Users,
} from 'lucide-react'
import {
  ActiveCall,
  api,
  CdrRecord,
  ConfigEnvelope,
  getToken,
  OnlineRegistration,
  PeerHealth,
  RevisionSummary,
  SecurityBan,
  setToken,
  SipAccount,
  SipTraceEvent,
  SipTraceSessionDetail,
  SipTraceSessionSummary,
  SystemStatus,
  TlsCertInfo,
  TopologyMode,
} from './api'

type Tab = 'dashboard' | 'calls' | 'topology' | 'accounts' | 'traces' | 'security' | 'revisions'

export default function App() {
  const [authed, setAuthed] = useState<boolean>(Boolean(getToken()))
  const [username, setUsername] = useState('admin')
  const [password, setPassword] = useState('')
  const [loginError, setLoginError] = useState('')
  const [tab, setTab] = useState<Tab>('dashboard')

  const [status, setStatus] = useState<SystemStatus | null>(null)
  const [cfgEnv, setCfgEnv] = useState<ConfigEnvelope | null>(null)
  const [cfgEditor, setCfgEditor] = useState('')
  const [cfgNote, setCfgNote] = useState('')
  const [revisions, setRevisions] = useState<RevisionSummary[]>([])
  const [accounts, setAccounts] = useState<SipAccount[]>([])
  const [bans, setBans] = useState<SecurityBan[]>([])
  const [calls, setCalls] = useState<ActiveCall[]>([])
  const [cdrs, setCdrs] = useState<CdrRecord[]>([])
  const [regs, setRegs] = useState<OnlineRegistration[]>([])
  const [traceSessions, setTraceSessions] = useState<SipTraceSessionSummary[]>([])
  const [traceFilter, setTraceFilter] = useState('')
  const [traceKind, setTraceKind] = useState<'all' | 'call' | 'register'>('all')
  const [sessionDetail, setSessionDetail] = useState<SipTraceSessionDetail | null>(null)
  const [selectedEvent, setSelectedEvent] = useState<SipTraceEvent | null>(null)
  const [peerHealth, setPeerHealth] = useState<PeerHealth[]>([])
  const [certInfo, setCertInfo] = useState<TlsCertInfo | null>(null)
  const [certPem, setCertPem] = useState('')
  const [keyPem, setKeyPem] = useState('')
  const [certSans, setCertSans] = useState('')
  const [simRealm, setSimRealm] = useState('lan')
  const [simCaller, setSimCaller] = useState('1001')
  const [simCallee, setSimCallee] = useState('1002')
  const [simSourceIp, setSimSourceIp] = useState('')
  const [simResult, setSimResult] = useState<string>('')
  const [notice, setNotice] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null)

  // Topology preset form
  const [presetMode, setPresetMode] = useState<TopologyMode>('lan_only')
  const [privIp, setPrivIp] = useState('0.0.0.0')
  const [pubIp, setPubIp] = useState('')

  // Account form
  const [accUser, setAccUser] = useState('')
  const [accRealm, setAccRealm] = useState('lan')
  const [accPass, setAccPass] = useState('')
  const [accDisplay, setAccDisplay] = useState('')

  // Ban form
  const [banIp, setBanIp] = useState('')
  const [banReason, setBanReason] = useState('')

  const notify = (kind: 'ok' | 'err', text: string) => {
    setNotice({ kind, text })
    setTimeout(() => setNotice((prev) => (prev?.text === text ? null : prev)), 4000)
  }

  const loadAll = useCallback(async () => {
    try {
      const [st, cfg, revs, accs, bn, cls, cdrList, regList, trList, phList, cert] = await Promise.all([
        api.status(),
        api.getConfig(),
        api.listRevisions(),
        api.listAccounts(),
        api.listBans(),
        api.listCalls(),
        api.listCdrs(),
        api.listRegistrations(),
        api.listTraceSessions(traceFilter, traceKind),
        api.listPeerHealth(),
        api.getCert(),
      ])
      setStatus(st)
      setCfgEnv(cfg)
      setCfgEditor(JSON.stringify(cfg.config, null, 2))
      if (cfg.config.realms.length > 0) {
        const firstRealm = cfg.config.realms[0].name
        setAccRealm((prev) =>
          cfg.config.realms.some((r) => r.name === prev) ? prev : firstRealm,
        )
        setSimRealm((prev) =>
          cfg.config.realms.some((r) => r.name === prev) ? prev : firstRealm,
        )
      }
      setRevisions(revs)
      setAccounts(accs)
      setBans(bn)
      setCalls(cls)
      setCdrs(cdrList)
      setRegs(regList)
      setTraceSessions(trList)
      setPeerHealth(phList)
      setCertInfo(cert)
    } catch (e) {
      if (e instanceof Error && e.message === 'UNAUTHORIZED') {
        setAuthed(false)
      } else if (e instanceof Error) {
        notify('err', e.message)
      }
    }
  }, [traceFilter, traceKind])

  async function openTraceSession(sessionId: string) {
    try {
      const detail = await api.getTraceSession(sessionId)
      setSessionDetail(detail)
      setSelectedEvent(detail.events[0] ?? null)
    } catch (e) {
      notify('err', e instanceof Error ? e.message : '加载通话详情失败')
    }
  }

  useEffect(() => {
    if (!authed) return
    void loadAll()
    const timer = setInterval(() => {
      api.status().then(setStatus).catch(() => {})
      api.listCalls().then(setCalls).catch(() => {})
      api.listRegistrations().then(setRegs).catch(() => {})
    }, 3000)
    return () => clearInterval(timer)
  }, [authed, loadAll])

  async function handleLogin(e: FormEvent) {
    e.preventDefault()
    setLoginError('')
    try {
      const res = await api.login(username, password)
      setToken(res.token)
      setAuthed(true)
      setPassword('')
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : '登录失败')
    }
  }

  function handleLogout() {
    setToken(null)
    setAuthed(false)
  }

  async function handleApplyPreset() {
    try {
      const env = await api.applyPreset(presetMode, privIp, pubIp)
      setCfgEnv(env)
      setCfgEditor(JSON.stringify(env.config, null, 2))
      notify('ok', `已应用拓扑预设，当前配置版本 #${env.revision}`)
      void loadAll()
    } catch (e) {
      notify('err', e instanceof Error ? e.message : '应用预设失败')
    }
  }

  async function handleSaveConfig() {
    try {
      const parsed = JSON.parse(cfgEditor)
      const env = await api.putConfig(parsed, cfgNote || 'Web 控制台编辑配置')
      setCfgEnv(env)
      setCfgNote('')
      notify('ok', `配置已校验并热生效（版本 #${env.revision}）`)
      void loadAll()
    } catch (e) {
      notify('err', e instanceof Error ? e.message : '保存失败')
    }
  }

  async function handleExportToml() {
    try {
      const tomlText = await api.exportToml()
      const blob = new Blob([tomlText], { type: 'application/toml' })
      const url = URL.createObjectURL(blob)
      const a = document.createElement('a')
      a.href = url
      a.download = `rustsbc-rev-${cfgEnv?.revision ?? 0}.toml`
      a.click()
      URL.revokeObjectURL(url)
    } catch (e) {
      notify('err', e instanceof Error ? e.message : '导出失败')
    }
  }

  async function handleCreateAccount(e: FormEvent) {
    e.preventDefault()
    try {
      await api.createAccount({
        username: accUser,
        realm: accRealm,
        password: accPass,
        display_name: accDisplay,
        max_contacts: 3,
      })
      setAccUser('')
      setAccPass('')
      setAccDisplay('')
      notify('ok', 'SIP 账号已创建')
      void loadAll()
    } catch (err) {
      notify('err', err instanceof Error ? err.message : '创建失败')
    }
  }

  async function handleAddBan(e: FormEvent) {
    e.preventDefault()
    try {
      await api.addBan(banIp, banReason || '手动封禁')
      setBanIp('')
      setBanReason('')
      notify('ok', '已加入安全封禁列表')
      void loadAll()
    } catch (err) {
      notify('err', err instanceof Error ? err.message : '操作失败')
    }
  }

  if (!authed) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 p-4">
        <form
          onSubmit={handleLogin}
          className="w-full max-w-sm rounded-2xl border border-slate-800 bg-slate-900/90 p-7 shadow-2xl space-y-5"
        >
          <div>
            <div className="inline-flex items-center gap-2 text-emerald-400 text-xs font-semibold tracking-wider uppercase">
              <Shield className="w-4 h-4" /> Session Border Controller
            </div>
            <h1 className="mt-1 text-2xl font-bold text-white">RustSBC 控制台</h1>
            <p className="mt-1 text-xs text-slate-400">
              单二进制 SIP B2BUA · RTP/WebRTC 网关 · 注册中心
            </p>
          </div>
          {loginError && (
            <div className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {loginError}
            </div>
          )}
          <div className="space-y-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">管理员账号</label>
              <input
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
                required
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">密码</label>
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="首次启动密码见服务日志"
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white focus:border-emerald-500 focus:outline-none"
                required
              />
            </div>
          </div>
          <button
            type="submit"
            className="w-full rounded-lg bg-emerald-500 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400 transition cursor-pointer"
          >
            登录管理台
          </button>
        </form>
      </div>
    )
  }

  const navItems: Array<{ id: Tab; label: string; icon: typeof Activity }> = [
    { id: 'dashboard', label: '运行总览', icon: Activity },
    { id: 'calls', label: '通话与话单', icon: PhoneCall },
    { id: 'topology', label: '拓扑与网络域', icon: Network },
    { id: 'accounts', label: '注册中心', icon: Users },
    { id: 'traces', label: 'SIP 信令追踪', icon: Radio },
    { id: 'security', label: '安全与封禁', icon: Shield },
    { id: 'revisions', label: '版本与回滚', icon: History },
  ]

  return (
    <div className="min-h-screen flex bg-slate-950 text-slate-100">
      {/* Sidebar */}
      <aside className="w-60 shrink-0 border-r border-slate-800 bg-slate-900/60 flex flex-col">
        <div className="px-5 py-5 border-b border-slate-800">
          <div className="flex items-center gap-2 text-emerald-400 font-bold text-lg">
            <Sliders className="w-5 h-5" /> RustSBC
          </div>
          <div className="mt-1 text-xs text-slate-400">
            v{status?.version ?? '0.1.0'} · Rev #{status?.active_revision ?? '-'}
          </div>
        </div>
        <nav className="flex-1 p-3 space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon
            const active = tab === item.id
            return (
              <button
                key={item.id}
                onClick={() => setTab(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-lg text-sm transition cursor-pointer ${
                  active
                    ? 'bg-emerald-500/15 text-emerald-300 font-medium border border-emerald-500/30'
                    : 'text-slate-400 hover:bg-slate-800/70 hover:text-slate-100'
                }`}
              >
                <Icon className="w-4 h-4" />
                {item.label}
              </button>
            )
          })}
        </nav>
        <div className="p-3 border-t border-slate-800">
          <button
            onClick={handleLogout}
            className="w-full flex items-center justify-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" /> 退出登录
          </button>
        </div>
      </aside>

      {/* Main */}
      <main className="flex-1 p-6 overflow-y-auto space-y-6">
        {notice && (
          <div
            className={`rounded-lg px-4 py-2.5 text-sm border ${
              notice.kind === 'ok'
                ? 'bg-emerald-500/10 border-emerald-500/40 text-emerald-300'
                : 'bg-rose-500/10 border-rose-500/40 text-rose-300'
            }`}
          >
            {notice.text}
          </div>
        )}

        {tab === 'dashboard' && status && (
          <div className="space-y-6">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h2 className="text-xl font-bold">节点运行总览</h2>
                <p className="text-xs text-slate-400 mt-1">
                  当前拓扑模式：<span className="text-emerald-400 font-mono">{cfgEnv?.config.topology}</span> · 运行时长 {status.uptime_secs}s
                </p>
              </div>
              <div className="flex items-center gap-2">
                <span
                  className={`px-3 py-1 rounded-full text-xs font-medium ${
                    status.mode === 'running'
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'bg-amber-500/15 text-amber-300 border border-amber-500/30'
                  }`}
                >
                  {status.mode === 'running' ? '运行中 Running' : '排空中 Draining'}
                </span>
                <button
                  onClick={async () => {
                    await api.reload()
                    notify('ok', '配置快照已热重载')
                    void loadAll()
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs hover:bg-slate-800 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" /> 热重载
                </button>
                {status.mode === 'running' ? (
                  <button
                    onClick={async () => {
                      await api.drain()
                      notify('ok', '已进入排空模式（新呼入将回 503）')
                      void loadAll()
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-1.5 text-xs text-amber-300 hover:bg-amber-500/20 cursor-pointer"
                  >
                    <PauseCircle className="w-3.5 h-3.5" /> 排空节点
                  </button>
                ) : (
                  <button
                    onClick={async () => {
                      await api.resume()
                      notify('ok', '已恢复接流')
                      void loadAll()
                    }}
                    className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-300 hover:bg-emerald-500/20 cursor-pointer"
                  >
                    <PlayCircle className="w-3.5 h-3.5" /> 恢复运行
                  </button>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
              {[
                { label: '活跃通话', value: status.metrics.active_calls, sub: `累计 ${status.metrics.total_calls} 通` },
                { label: '在线注册终端', value: status.metrics.active_registrations, sub: `本地账号 ${accounts.length} 个` },
                { label: '网络域 / 路由', value: `${status.realms_count} / ${status.routes_count}`, sub: `对端线路 ${status.peers_count} 个` },
                { label: '防火墙拦截', value: status.metrics.blocked_packets, sub: `封禁规则 ${bans.length} 条` },
              ].map((card) => (
                <div key={card.label} className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
                  <div className="text-xs text-slate-400">{card.label}</div>
                  <div className="mt-2 text-2xl font-bold text-white font-mono">{card.value}</div>
                  <div className="mt-1 text-xs text-slate-500">{card.sub}</div>
                </div>
              ))}
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">当前已生效网络域（Realms）</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-4">名称</th>
                      <th className="py-2 pr-4">SIP 监听</th>
                      <th className="py-2 pr-4">对外宣告 IP</th>
                      <th className="py-2 pr-4">协议</th>
                      <th className="py-2 pr-4">RTP 端口段</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {cfgEnv?.config.realms.map((r) => (
                      <tr key={r.name}>
                        <td className="py-2.5 pr-4 text-emerald-300 font-semibold">{r.name}</td>
                        <td className="py-2.5 pr-4">{r.sip_bind}</td>
                        <td className="py-2.5 pr-4">{r.sip_advertise || '-'}</td>
                        <td className="py-2.5 pr-4 uppercase">{r.transports.join(', ')}</td>
                        <td className="py-2.5 pr-4">
                          {r.rtp_port_min} - {r.rtp_port_max}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">上游对端 OPTIONS 探活状态（Peers Health）</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-4">线路名称</th>
                      <th className="py-2 pr-4">所属域</th>
                      <th className="py-2 pr-4">目标地址</th>
                      <th className="py-2 pr-4">状态</th>
                      <th className="py-2 pr-4">RTT</th>
                      <th className="py-2 pr-4">最近探测</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {peerHealth.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-5 text-center text-slate-500 font-sans">
                          暂无 OPTIONS 探活数据（启用 Peer 的 options_ping 后自动采集）
                        </td>
                      </tr>
                    ) : (
                      peerHealth.map((p) => (
                        <tr key={p.name}>
                          <td className="py-2.5 pr-4 text-slate-200">{p.name}</td>
                          <td className="py-2.5 pr-4">{p.realm}</td>
                          <td className="py-2.5 pr-4">{p.target}</td>
                          <td className="py-2.5 pr-4">
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10px] ${
                                p.online
                                  ? 'bg-emerald-500/15 text-emerald-300'
                                  : 'bg-rose-500/15 text-rose-300'
                              }`}
                            >
                              {p.online ? 'ONLINE' : `OFFLINE (${p.consecutive_failures})`}
                            </span>
                          </td>
                          <td className="py-2.5 pr-4">{p.rtt_ms != null ? `${p.rtt_ms}ms` : '-'}</td>
                          <td className="py-2.5 pr-4 text-slate-400">{p.last_checked_at}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {tab === 'calls' && (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-bold">活跃通话监控 & 历史话单（CDR）</h2>
              <button
                onClick={() => void loadAll()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs hover:bg-slate-800 cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" /> 刷新
              </button>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">活跃 B2BUA 通话（{calls.length}）</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3">主叫 → 被叫</th>
                      <th className="py-2 pr-3">网络域桥接</th>
                      <th className="py-2 pr-3">目标线路</th>
                      <th className="py-2 pr-3">状态 / 媒体</th>
                      <th className="py-2 pr-3">RTP 包数 (A / B)</th>
                      <th className="py-2 pr-3">时长</th>
                      <th className="py-2 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {calls.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="py-6 text-center text-slate-500 font-sans">
                          当前无活跃通话
                        </td>
                      </tr>
                    ) : (
                      calls.map((c) => (
                        <tr key={c.id}>
                          <td className="py-2.5 pr-3 text-emerald-300">
                            {c.caller} → {c.callee}
                          </td>
                          <td className="py-2.5 pr-3">
                            {c.inbound_realm} → {c.outbound_realm}
                          </td>
                          <td className="py-2.5 pr-3">{c.peer}</td>
                          <td className="py-2.5 pr-3">
                            {c.state} / {c.media_mode}
                          </td>
                          <td className="py-2.5 pr-3">
                            {c.media.leg_a_rx_packets} / {c.media.leg_b_rx_packets}
                          </td>
                          <td className="py-2.5 pr-3">{c.duration_secs}s</td>
                          <td className="py-2.5 text-right">
                            <button
                              onClick={async () => {
                                await api.hangupCall(c.id)
                                notify('ok', '已下发强拆指令')
                                void loadAll()
                              }}
                              className="inline-flex items-center gap-1 text-rose-400 hover:text-rose-300 cursor-pointer font-sans"
                            >
                              <PhoneOff className="w-3.5 h-3.5" /> 强拆
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">近期话单（CDR）</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3">主叫 → 被叫</th>
                      <th className="py-2 pr-3">域路由</th>
                      <th className="py-2 pr-3">通话时长</th>
                      <th className="py-2 pr-3">挂断原因</th>
                      <th className="py-2 pr-3">结束时间</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {cdrs.length === 0 ? (
                      <tr>
                        <td colSpan={5} className="py-6 text-center text-slate-500 font-sans">
                          暂无历史话单
                        </td>
                      </tr>
                    ) : (
                      cdrs.map((r) => (
                        <tr key={r.id}>
                          <td className="py-2.5 pr-3 text-slate-200">
                            {r.caller} → {r.callee}
                          </td>
                          <td className="py-2.5 pr-3">
                            {r.inbound_realm} → {r.outbound_realm}
                          </td>
                          <td className="py-2.5 pr-3">{r.duration_secs}s</td>
                          <td className="py-2.5 pr-3 text-amber-300">{r.hangup_cause}</td>
                          <td className="py-2.5 pr-3 text-slate-400">{r.ended_at}</td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        )}

        {tab === 'topology' && (
          <div className="space-y-6">
            <div className="flex items-center justify-between">
              <h2 className="text-xl font-bold">拓扑预设向导 & 声明式配置</h2>
              <button
                onClick={handleExportToml}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs hover:bg-slate-800 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" /> 导出 TOML
              </button>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
              <div className="text-sm font-semibold">一键切换三种 ECS 部署拓扑</div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {[
                  { id: 'ext_to_int' as TopologyMode, title: '外网 ↔ 内网', desc: 'ECS 公网 EIP 接入终端/运营商，桥接内网 FreeSWITCH/PBX' },
                  { id: 'ext_to_ext' as TopologyMode, title: '外网 ↔ 外网', desc: 'ECS 作为公网锚点，打通 NAT 终端互通或远端 Trunk' },
                  { id: 'lan_only' as TopologyMode, title: '纯内网模式', desc: '内网多集群隔离、拓扑隐藏与 B2BUA 规范化' },
                ].map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    onClick={() => setPresetMode(opt.id)}
                    className={`text-left rounded-xl p-4 border transition cursor-pointer ${
                      presetMode === opt.id
                        ? 'border-emerald-500 bg-emerald-500/10'
                        : 'border-slate-800 bg-slate-950/60 hover:border-slate-700'
                    }`}
                  >
                    <div className="font-semibold text-sm text-white">{opt.title}</div>
                    <div className="text-xs text-slate-400 mt-1">{opt.desc}</div>
                  </button>
                ))}
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 items-end">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">ECS 私网 IP</label>
                  <input
                    value={privIp}
                    onChange={(e) => setPrivIp(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">公网 EIP（纯内网可留空）</label>
                  <input
                    value={pubIp}
                    onChange={(e) => setPubIp(e.target.value)}
                    placeholder="例如 1.2.3.4"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
                  />
                </div>
                <button
                  onClick={handleApplyPreset}
                  className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
                >
                  生成并应用预设
                </button>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
              <div className="text-sm font-semibold">在线路由模拟测试（Route Simulator）</div>
              <div className="grid grid-cols-1 md:grid-cols-5 gap-3 items-end">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">入局 Realm</label>
                  <input
                    value={simRealm}
                    onChange={(e) => setSimRealm(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">来源 IP（可选）</label>
                  <input
                    value={simSourceIp}
                    onChange={(e) => setSimSourceIp(e.target.value)}
                    placeholder="172.16.0.10"
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">主叫号码</label>
                  <input
                    value={simCaller}
                    onChange={(e) => setSimCaller(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
                  />
                </div>
                <div>
                  <label className="block text-xs text-slate-400 mb-1">被叫号码</label>
                  <input
                    value={simCallee}
                    onChange={(e) => setSimCallee(e.target.value)}
                    className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs font-mono"
                  />
                </div>
                <button
                  onClick={async () => {
                    const res = await api.testRoute({
                      inbound_realm: simRealm,
                      source_ip: simSourceIp || undefined,
                      caller: simCaller,
                      callee: simCallee,
                    })
                    setSimResult(JSON.stringify(res, null, 2))
                  }}
                  className="rounded-lg bg-sky-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-sky-400 cursor-pointer"
                >
                  模拟匹配
                </button>
              </div>
              {simResult && (
                <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-xs font-mono text-emerald-300 overflow-x-auto">
                  {simResult}
                </pre>
              )}
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-3">
              <div className="flex items-center justify-between">
                <div className="text-sm font-semibold">完整业务配置（Realms / Peers / Routes / Registrar / Security）</div>
                <span className="text-xs text-slate-400">当前生效版本 #{cfgEnv?.revision}</span>
              </div>
              <textarea
                value={cfgEditor}
                onChange={(e) => setCfgEditor(e.target.value)}
                rows={18}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-200 focus:border-emerald-500 focus:outline-none"
              />
              <div className="flex gap-3">
                <input
                  value={cfgNote}
                  onChange={(e) => setCfgNote(e.target.value)}
                  placeholder="本次变更备注（写入配置历史）"
                  className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs"
                />
                <button
                  onClick={handleSaveConfig}
                  className="rounded-lg bg-emerald-500 px-5 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
                >
                  校验并热生效
                </button>
              </div>
            </div>
          </div>
        )}

        {tab === 'accounts' && (
          <div className="space-y-6">
            <h2 className="text-xl font-bold">SIP 注册账号管理（Registrar）</h2>
            <form
              onSubmit={handleCreateAccount}
              className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
            >
              <div>
                <label className="block text-xs text-slate-400 mb-1">分机/用户名</label>
                <input
                  value={accUser}
                  onChange={(e) => setAccUser(e.target.value)}
                  placeholder="1001"
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">所属域 (Realm)</label>
                <input
                  value={accRealm}
                  onChange={(e) => setAccRealm(e.target.value)}
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">鉴权密码</label>
                <input
                  value={accPass}
                  onChange={(e) => setAccPass(e.target.value)}
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs text-slate-400 mb-1">显示名</label>
                <input
                  value={accDisplay}
                  onChange={(e) => setAccDisplay(e.target.value)}
                  placeholder="坐席 A"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <button
                type="submit"
                className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
              >
                新增账号
              </button>
            </form>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">在线注册终端（{regs.length}）</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3">用户名</th>
                      <th className="py-2 pr-3">Realm</th>
                      <th className="py-2 pr-3">真实 NAT 地址</th>
                      <th className="py-2 pr-3">User-Agent</th>
                      <th className="py-2 pr-3">剩余有效期</th>
                      <th className="py-2 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {regs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-slate-500 font-sans">
                          当前无在线注册终端
                        </td>
                      </tr>
                    ) : (
                      regs.map((r) => (
                        <tr key={r.id}>
                          <td className="py-2.5 pr-3 text-emerald-300">{r.username}</td>
                          <td className="py-2.5 pr-3">{r.realm}</td>
                          <td className="py-2.5 pr-3">{r.target_addr}</td>
                          <td className="py-2.5 pr-3 font-sans text-slate-300">{r.user_agent || '-'}</td>
                          <td className="py-2.5 pr-3">{r.remaining_secs}s</td>
                          <td className="py-2.5 text-right">
                            <button
                              onClick={async () => {
                                await api.kickRegistration(r.id)
                                notify('ok', `已踢下线 ${r.username}`)
                                void loadAll()
                              }}
                              className="text-rose-400 hover:text-rose-300 cursor-pointer font-sans"
                            >
                              踢下线
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">本地鉴权账号列表（{accounts.length}）</h3>
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2">用户名</th>
                    <th className="py-2">Realm</th>
                    <th className="py-2">显示名</th>
                    <th className="py-2">最大终端数</th>
                    <th className="py-2">创建时间</th>
                    <th className="py-2 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {accounts.length === 0 ? (
                    <tr>
                      <td colSpan={6} className="py-6 text-center text-slate-500">
                        暂无本地 SIP 账号
                      </td>
                    </tr>
                  ) : (
                    accounts.map((a) => (
                      <tr key={a.id}>
                        <td className="py-2.5 font-mono text-emerald-300">{a.username}</td>
                        <td className="py-2.5 font-mono">{a.realm}</td>
                        <td className="py-2.5">{a.display_name || '-'}</td>
                        <td className="py-2.5">{a.max_contacts}</td>
                        <td className="py-2.5 text-slate-400">{a.created_at}</td>
                        <td className="py-2.5 text-right">
                          <button
                            onClick={async () => {
                              await api.deleteAccount(a.id)
                              notify('ok', `已删除账号 ${a.username}`)
                              void loadAll()
                            }}
                            className="inline-flex items-center gap-1 text-rose-400 hover:text-rose-300 cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" /> 删除
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === 'traces' && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-xl font-bold">SIP 信令追踪（按通话合并）</h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  点击左侧任意通话或注册记录，右侧自动渲染 A 腿 ⇄ RustSBC ⇄ B 腿 完整时序流程与每条 SIP/SDP 报文
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex rounded-lg border border-slate-700 bg-slate-950 p-0.5 text-xs">
                  {(
                    [
                      ['all', '全部'],
                      ['call', '仅通话'],
                      ['register', '仅注册'],
                    ] as const
                  ).map(([k, label]) => (
                    <button
                      key={k}
                      onClick={async () => {
                        setTraceKind(k)
                        const list = await api.listTraceSessions(traceFilter, k)
                        setTraceSessions(list)
                      }}
                      className={`px-2.5 py-1 rounded-md cursor-pointer transition ${
                        traceKind === k
                          ? 'bg-emerald-500 text-slate-950 font-semibold'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
                <input
                  value={traceFilter}
                  onChange={(e) => setTraceFilter(e.target.value)}
                  placeholder="按 Call-ID / 号码 / 状态筛选"
                  className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs w-56"
                />
                <button
                  onClick={async () => {
                    const list = await api.listTraceSessions(traceFilter, traceKind)
                    setTraceSessions(list)
                    if (sessionDetail) {
                      void openTraceSession(sessionDetail.summary.session_id)
                    }
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" /> 刷新
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
              {/* 左侧：按通话/注册合并的会话列表 */}
              <div className="xl:col-span-5 rounded-xl border border-slate-800 bg-slate-900/70 p-4 overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-2">类型</th>
                      <th className="py-2 pr-2">主叫 → 被叫</th>
                      <th className="py-2 pr-2">状态</th>
                      <th className="py-2 pr-2 text-right">消息</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {traceSessions.length === 0 ? (
                      <tr>
                        <td colSpan={4} className="py-10 text-center text-slate-500 font-sans">
                          暂无信令会话记录
                        </td>
                      </tr>
                    ) : (
                      traceSessions.map((s) => {
                        const active = sessionDetail?.summary.session_id === s.session_id
                        const isErr = s.status.startsWith('4') || s.status.startsWith('5')
                        const isOk = s.status.startsWith('2') || s.status === 'BYE'
                        return (
                          <tr
                            key={s.session_id}
                            onClick={() => void openTraceSession(s.session_id)}
                            className={`cursor-pointer transition hover:bg-slate-800/60 ${
                              active ? 'bg-emerald-500/10' : ''
                            }`}
                          >
                            <td className="py-2.5 pr-2">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] font-semibold uppercase ${
                                  s.kind === 'call'
                                    ? 'bg-emerald-500/20 text-emerald-300'
                                    : 'bg-sky-500/20 text-sky-300'
                                }`}
                              >
                                {s.kind === 'call' ? 'CALL' : s.kind === 'register' ? 'REG' : 'SIP'}
                              </span>
                            </td>
                            <td className="py-2.5 pr-2">
                              <div className="text-slate-100">
                                {s.from_user || '-'} → {s.to_user || '-'}
                              </div>
                              <div className="text-[10px] text-slate-500 truncate max-w-[190px]">
                                [{s.realm}] {s.started_at.slice(11, 19)} · {s.session_id}
                              </div>
                            </td>
                            <td className="py-2.5 pr-2">
                              <span
                                className={`px-1.5 py-0.5 rounded text-[10px] ${
                                  isErr
                                    ? 'bg-rose-500/20 text-rose-300'
                                    : isOk
                                      ? 'bg-emerald-500/20 text-emerald-300'
                                      : 'bg-amber-500/20 text-amber-300'
                                }`}
                              >
                                {s.status}
                              </span>
                            </td>
                            <td className="py-2.5 pr-2 text-right text-slate-400">
                              {s.event_count} 条
                            </td>
                          </tr>
                        )
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* 右侧：完整通话时序流程图 + 单步原始 SIP/SDP 报文 */}
              <div className="xl:col-span-7 space-y-4">
                {!sessionDetail ? (
                  <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-10 text-center text-xs text-slate-500">
                    点击左侧任意一条通话/注册记录，查看完整的 A/B 双腿信令时序流程图与报文详情
                  </div>
                ) : (
                  <>
                    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-3">
                      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
                        <div>
                          <div className="text-sm font-semibold text-white font-mono">
                            {sessionDetail.summary.from_user || '-'} → {sessionDetail.summary.to_user || '-'}
                          </div>
                          <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                            Session: {sessionDetail.summary.session_id} · 共 {sessionDetail.events.length} 条信令 · 域 {sessionDetail.summary.realm}
                          </div>
                        </div>
                        <span className="px-2.5 py-1 rounded-full text-xs font-mono bg-slate-800 text-emerald-300">
                          {sessionDetail.summary.status}
                        </span>
                      </div>

                      {/* 三栏可视化 SIP 流程图 */}
                      <div className="grid grid-cols-3 text-center text-[11px] font-semibold text-slate-400 pb-1">
                        <div>A 腿（主叫 / 终端）</div>
                        <div className="text-emerald-400">RustSBC</div>
                        <div>B 腿（被叫 / 上游线路）</div>
                      </div>
                      <div className="space-y-1.5 max-h-[290px] overflow-y-auto pr-1">
                        {(() => {
                          const t0 = sessionDetail.events[0]?.timestamp_ms ?? 0
                          return sessionDetail.events.map((ev) => {
                            const delta = Math.max(0, ev.timestamp_ms - t0)
                            const isSelected = selectedEvent?.seq === ev.seq
                            const isB = ev.leg === 'B'
                            const isIn = ev.direction === 'in'
                            const m = ev.method_or_status
                            const badgeColor =
                              m.startsWith('4') || m.startsWith('5')
                                ? 'text-rose-300 border-rose-500/40 bg-rose-500/10'
                                : m.startsWith('2')
                                  ? 'text-emerald-300 border-emerald-500/40 bg-emerald-500/10'
                                  : m === 'BYE' || m === 'CANCEL'
                                    ? 'text-purple-300 border-purple-500/40 bg-purple-500/10'
                                    : m.startsWith('18')
                                      ? 'text-amber-300 border-amber-500/40 bg-amber-500/10'
                                      : 'text-sky-300 border-sky-500/40 bg-sky-500/10'

                            return (
                              <button
                                key={ev.seq}
                                type="button"
                                onClick={() => setSelectedEvent(ev)}
                                className={`w-full grid grid-cols-12 items-center gap-2 rounded-lg px-2.5 py-1.5 text-[11px] font-mono border transition cursor-pointer ${
                                  isSelected
                                    ? 'border-emerald-500 bg-slate-800/90'
                                    : 'border-slate-800/70 bg-slate-950/60 hover:bg-slate-800/50'
                                }`}
                              >
                                <span className="col-span-2 text-left text-[10px] text-slate-500">
                                  +{delta}ms
                                </span>
                                {/* A <-> SBC 列 */}
                                <div className="col-span-5 flex items-center justify-center">
                                  {!isB ? (
                                    <span className={`px-2 py-0.5 rounded border text-[10px] ${badgeColor}`}>
                                      {isIn ? `${m} ──▶` : `◀── ${m}`}
                                    </span>
                                  ) : (
                                    <span className="text-slate-700">│</span>
                                  )}
                                </div>
                                {/* SBC <-> B 列 */}
                                <div className="col-span-5 flex items-center justify-center">
                                  {isB ? (
                                    <span className={`px-2 py-0.5 rounded border text-[10px] ${badgeColor}`}>
                                      {isIn ? `◀── ${m}` : `${m} ──▶`}
                                    </span>
                                  ) : (
                                    <span className="text-slate-700">│</span>
                                  )}
                                </div>
                              </button>
                            )
                          })
                        })()}
                      </div>
                    </div>

                    {/* 选中单步的完整 SIP / SDP 原文 */}
                    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 space-y-2">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold text-slate-200">
                          报文原文 {selectedEvent ? `[${selectedEvent.leg} 腿 · ${selectedEvent.direction.toUpperCase()} · ${selectedEvent.method_or_status}]` : ''}
                        </span>
                        {selectedEvent && (
                          <span className="font-mono text-[11px] text-slate-400">
                            Call-ID: {selectedEvent.call_id} · 对端: {selectedEvent.peer_addr}
                          </span>
                        )}
                      </div>
                      <pre className="rounded-lg bg-slate-950 border border-slate-800 p-3 text-[11px] font-mono text-slate-300 overflow-auto max-h-[320px] whitespace-pre-wrap break-all">
                        {selectedEvent
                          ? `${selectedEvent.timestamp}\n${selectedEvent.raw_message}`
                          : '点击上方时序图中的任意一步查看完整 SIP/SDP 原文'}
                      </pre>
                    </div>
                  </>
                )}
              </div>
            </div>
          </div>
        )}

        {tab === 'security' && (
          <div className="space-y-6">
            <h2 className="text-xl font-bold">边界安全与 IP 封禁</h2>
            <form
              onSubmit={handleAddBan}
              className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 grid grid-cols-1 md:grid-cols-4 gap-3 items-end"
            >
              <div>
                <label className="block text-xs text-slate-400 mb-1">IP / CIDR</label>
                <input
                  value={banIp}
                  onChange={(e) => setBanIp(e.target.value)}
                  placeholder="203.0.113.5 或 203.0.113.0/24"
                  required
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm font-mono"
                />
              </div>
              <div className="md:col-span-2">
                <label className="block text-xs text-slate-400 mb-1">封禁原因</label>
                <input
                  value={banReason}
                  onChange={(e) => setBanReason(e.target.value)}
                  placeholder="SIP 恶意扫描 / 暴力破解"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm"
                />
              </div>
              <button
                type="submit"
                className="rounded-lg bg-rose-500 px-4 py-2 text-sm font-semibold text-white hover:bg-rose-400 cursor-pointer"
              >
                加入黑名单
              </button>
            </form>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">在线注册终端（{regs.length}）</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3">用户名</th>
                      <th className="py-2 pr-3">Realm</th>
                      <th className="py-2 pr-3">真实 NAT 地址</th>
                      <th className="py-2 pr-3">User-Agent</th>
                      <th className="py-2 pr-3">剩余有效期</th>
                      <th className="py-2 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {regs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-slate-500 font-sans">
                          当前无在线注册终端
                        </td>
                      </tr>
                    ) : (
                      regs.map((r) => (
                        <tr key={r.id}>
                          <td className="py-2.5 pr-3 text-emerald-300">{r.username}</td>
                          <td className="py-2.5 pr-3">{r.realm}</td>
                          <td className="py-2.5 pr-3">{r.target_addr}</td>
                          <td className="py-2.5 pr-3 font-sans text-slate-300">{r.user_agent || '-'}</td>
                          <td className="py-2.5 pr-3">{r.remaining_secs}s</td>
                          <td className="py-2.5 text-right">
                            <button
                              onClick={async () => {
                                await api.kickRegistration(r.id)
                                notify('ok', `已踢下线 ${r.username}`)
                                void loadAll()
                              }}
                              className="text-rose-400 hover:text-rose-300 cursor-pointer font-sans"
                            >
                              踢下线
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">本地鉴权账号列表（{accounts.length}）</h3>
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2">IP / CIDR</th>
                    <th className="py-2">原因</th>
                    <th className="py-2">过期时间</th>
                    <th className="py-2 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {bans.length === 0 ? (
                    <tr>
                      <td colSpan={4} className="py-6 text-center text-slate-500">
                        当前无封禁记录
                      </td>
                    </tr>
                  ) : (
                    bans.map((b) => (
                      <tr key={b.id}>
                        <td className="py-2.5 font-mono text-rose-300">{b.ip}</td>
                        <td className="py-2.5">{b.reason}</td>
                        <td className="py-2.5 text-slate-400">{b.expires_at || '永久'}</td>
                        <td className="py-2.5 text-right">
                          <button
                            onClick={async () => {
                              await api.removeBan(b.id)
                              notify('ok', `已解封 ${b.ip}`)
                              void loadAll()
                            }}
                            className="text-emerald-400 hover:text-emerald-300 cursor-pointer"
                          >
                            解封
                          </button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="text-sm font-semibold">SIP TLS 证书管理（支持热重载）</h3>
                  <p className="text-xs text-slate-400 mt-0.5">
                    当前状态：{certInfo ? (certInfo.is_self_signed ? '自动自签证书' : '自定义上传证书') : '-'} · 更新于 {certInfo?.updated_at ?? '-'}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <input
                    value={certSans}
                    onChange={(e) => setCertSans(e.target.value)}
                    placeholder="额外 SAN 域名/IP（逗号分隔）"
                    className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs w-56"
                  />
                  <button
                    type="button"
                    onClick={async () => {
                      const sans = certSans.split(',').map((s) => s.trim()).filter(Boolean)
                      const info = await api.regenerateCert(sans)
                      setCertInfo(info)
                      notify('ok', '已重新生成自签证书并热重载 TLS 监听')
                    }}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs hover:bg-slate-800 cursor-pointer"
                  >
                    重建自签证书
                  </button>
                </div>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                <textarea
                  value={certPem}
                  onChange={(e) => setCertPem(e.target.value)}
                  rows={5}
                  placeholder="-----BEGIN CERTIFICATE-----"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs"
                />
                <textarea
                  value={keyPem}
                  onChange={(e) => setKeyPem(e.target.value)}
                  rows={5}
                  placeholder="-----BEGIN PRIVATE KEY-----"
                  className="w-full rounded-lg border border-slate-700 bg-slate-950 p-2.5 font-mono text-xs"
                />
              </div>
              <button
                type="button"
                onClick={async () => {
                  try {
                    const info = await api.putCert(certPem, keyPem)
                    setCertInfo(info)
                    setCertPem('')
                    setKeyPem('')
                    notify('ok', '自定义 TLS 证书已保存并热生效')
                  } catch (e) {
                    notify('err', e instanceof Error ? e.message : '证书校验失败')
                  }
                }}
                className="rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
              >
                上传并热重载证书
              </button>
            </div>
          </div>
        )}

        {tab === 'revisions' && (
          <div className="space-y-4">
            <h2 className="text-xl font-bold">配置历史版本与一键回滚</h2>
            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">在线注册终端（{regs.length}）</h3>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="text-slate-400 border-b border-slate-800">
                    <tr>
                      <th className="py-2 pr-3">用户名</th>
                      <th className="py-2 pr-3">Realm</th>
                      <th className="py-2 pr-3">真实 NAT 地址</th>
                      <th className="py-2 pr-3">User-Agent</th>
                      <th className="py-2 pr-3">剩余有效期</th>
                      <th className="py-2 text-right">操作</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70 font-mono">
                    {regs.length === 0 ? (
                      <tr>
                        <td colSpan={6} className="py-6 text-center text-slate-500 font-sans">
                          当前无在线注册终端
                        </td>
                      </tr>
                    ) : (
                      regs.map((r) => (
                        <tr key={r.id}>
                          <td className="py-2.5 pr-3 text-emerald-300">{r.username}</td>
                          <td className="py-2.5 pr-3">{r.realm}</td>
                          <td className="py-2.5 pr-3">{r.target_addr}</td>
                          <td className="py-2.5 pr-3 font-sans text-slate-300">{r.user_agent || '-'}</td>
                          <td className="py-2.5 pr-3">{r.remaining_secs}s</td>
                          <td className="py-2.5 text-right">
                            <button
                              onClick={async () => {
                                await api.kickRegistration(r.id)
                                notify('ok', `已踢下线 ${r.username}`)
                                void loadAll()
                              }}
                              className="text-rose-400 hover:text-rose-300 cursor-pointer font-sans"
                            >
                              踢下线
                            </button>
                          </td>
                        </tr>
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
              <h3 className="text-sm font-semibold mb-3">本地鉴权账号列表（{accounts.length}）</h3>
              <table className="w-full text-left text-xs">
                <thead className="text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2">版本</th>
                    <th className="py-2">备注</th>
                    <th className="py-2">操作人</th>
                    <th className="py-2">时间</th>
                    <th className="py-2 text-right">操作</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {revisions.map((r) => (
                    <tr key={r.revision}>
                      <td className="py-2.5 font-mono text-emerald-300">#{r.revision}</td>
                      <td className="py-2.5">{r.note}</td>
                      <td className="py-2.5">{r.created_by}</td>
                      <td className="py-2.5 text-slate-400">{r.created_at}</td>
                      <td className="py-2.5 text-right">
                        <button
                          onClick={async () => {
                            const env = await api.rollback(r.revision)
                            notify('ok', `已回滚至 #${r.revision}（生成新版本 #${env.revision}）`)
                            void loadAll()
                          }}
                          className="text-amber-300 hover:text-amber-200 cursor-pointer"
                        >
                          回滚到此版本
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </main>
    </div>
  )
}
