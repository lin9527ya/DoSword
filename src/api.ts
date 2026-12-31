// 与 src-tauri/src/domain.rs 对应的 invoke 封装。
// 类型由 Rust 侧 ts-rs 生成（src/generated/domain.ts），重新生成：pnpm gen:types
import { invoke } from "@tauri-apps/api/core";

import type {
  Workspace,
  ShellProfile,
  ShellPage,
  ShellQuery,
  ShellSummary,
  AuditFilter,
  AuditPage,
  Dashboard,
  ProbeResult,
  AppSettings,
  ProtocolMeta,
  CommandOutput,
  DirListing,
  FileContent,
  ConnectResult,
  SessionInfo,
  TransferOutcome,
  DbConnection,
  DbProbeResult,
  DbQueryResult,
  RequestRecord,
  PluginManifest,
  GenerateShellResult,
  HttpSendResult,
  ImportResult,
  ProxyTestResult,
  FileChunk,
  McpStatus,
  McpCallRecord,
  McpPendingApproval,
  PlaybookReport,
  FeatureManifest,
  MemoryShell,
  MemshellCapability,
} from "./generated/domain";

export type * from "./generated/domain";

/** 批量编排的单个目标结果。 */
export type OrchestrationOutcome = {
  shellId: string;
  shellName: string;
  ok: boolean;
  elapsedMs: number;
  output: string;
  error: string;
};

/** 批量编排汇总。 */
export type OrchestrationReport = {
  total: number;
  ok: number;
  failed: number;
  outcomes: OrchestrationOutcome[];
};

/** 已启动的代理链。 */
export type ProxyChainInfo = {
  chainId: string;
  localAddr: string;
  hops?: number;
};

// --- P1–P7 新增后端命令的类型（非 ts-rs 生成，按 JSON 契约手写） ---

export type PolicyCircuitState = "NORMAL" | "DEGRADED" | "FROZEN";

export type PolicyStatus = {
  bundle: string;
  version: number;
  circuitState: PolicyCircuitState;
  pendingApprovals: number;
};

export type PolicyApproval = {
  id: string;
  op: string;
  target: string;
  summary: string;
  paramsDigest: string;
  requestedAt: number;
};

export type LedgerEntry = {
  seq: number;
  prevHash: string;
  entryHash: string;
  timestamp: string;
  engagementId: string;
  traceId: string;
  opId: string;
  actor: string;
  targetInstanceId: string;
  op: string;
  paramsDigest: string;
  policyBundle: string;
  policyId: string;
  decision: string;
  reasonCode: string;
  phase: string;
  detail: string;
  artifacts: string;
  compensation: string;
  defenseProfileHash: string;
};

export type OpEnvelope = {
  status: "ok" | "error";
  errorCode: string | null;
  executionMode: string;
  riskTier: string;
  trustLevel: string;
  data: unknown;
  meta: {
    truncated: boolean;
    nextCursor: string | null;
    spillArtifactId: string | null;
    durationMs: number;
    totalEstimated: number | null;
    scannedFiles: number | null;
    scannedBytes: number | null;
    budgetExhausted: boolean;
    jobId: string | null;
  };
};

export type OpJob = {
  id: string;
  op: string;
  paramsDigest: string;
  /** queued / running / succeeded / failed / cancelled / interrupted */
  status: string;
  createdAt: string;
  startedAt: string | null;
  finishedAt: string | null;
  result: OpEnvelope | null;
  error: string | null;
};

export type KgNode = {
  id: string;
  nodeType: string;
  name: string;
  instanceScope: string;
  track: "fact" | "hypothesis" | string;
  status: string;
  trustLevel: string;
  confidence: number;
  attrs: unknown;
  evidence: unknown;
  observedAt: string;
  ttlSec: number | null;
  updatedAt: string;
  contextApproved: boolean;
};

export type KgEdge = {
  id: string;
  srcId: string;
  edgeType: string;
  dstId: string;
  evidence: unknown;
  observedAt: string;
};

export type KgGraph = {
  nodes: KgNode[];
  edges: KgEdge[];
};

export type KgStats = {
  nodes: number;
  facts: number;
  hypotheses: number;
  edges: number;
  stale: number;
  untrustedWithheld: number;
};

export type TunnelStats = {
  framesSent: number;
  framesReceived: number;
  bytesSent: number;
  bytesReceived: number;
  streamsOpened: number;
  streamsClosed: number;
  streamsReset: number;
};

export type TunnelSummary = {
  tunnelId: string;
  carrierMode: string;
  ttlSecs: number;
  maxStreams: number;
  maxBandwidthBytesPerSec: number;
  activeStreams: number;
  stats: TunnelStats;
  expired: boolean;
  carrierReady: boolean;
  carrierEndpoint: string | null;
};

export type TunnelOpenRequest = {
  peer: string;
  carrierMode?: string | null;
  ttlSecs?: number | null;
  maxStreams?: number | null;
  maxBandwidthBytesPerSec?: number | null;
  sessionId?: string | null;
  remoteDir?: string | null;
  carrierRolloverMs?: number | null;
  meshRelay?: boolean | null;
  autoRebind?: boolean | null;
};

export type TunnelSocksAuthLock = {
  /** "ip" | "username" | "global" */
  scope: string;
  target: string;
  remainingSecs: number;
};

export type TunnelSocksInfo = {
  id: string;
  tunnelId: string;
  localAddr: string;
  port: number;
  locks?: TunnelSocksAuthLock[];
};

export type TunnelSocksUnlockResult = {
  id: string;
  tunnelId: string;
  unlockedIps: number;
  unlockedUsernames: number;
  unlockedGlobal?: boolean;
  locks: TunnelSocksAuthLock[];
};

export type C2RelayInfo = {
  id: string;
  tunnelId: string;
  localAddr: string;
  port: number;
  target: string;
};

export type C2MailboxMessage = {
  id: number;
  dataB64: string;
};

export type C2MailboxBatch = {
  tunnelId: string;
  messages: C2MailboxMessage[];
  nextId: number;
};

export type CarrierHealth = {
  healthy: boolean;
  ok: boolean;
  latencyMs: number;
  mode: "dual_channel" | "short_poll" | "full_duplex" | string;
  persistent: boolean;
  fullDuplex: boolean;
  halfDuplexChunked: boolean;
  shortPoll: boolean;
  wsClosed: boolean | null;
  affinity: {
    cookies: Record<string, string>;
    routeHeaders: Record<string, string>;
    captures: number;
  };
  metrics: {
    requests: number;
    failures: number;
    consecutiveFailures: number;
    pullWindows: number;
    rollovers: number;
    rebinds: number;
    lastLatencyMs: number;
  };
  rolloverIntervalMs: number;
  autoRebind: boolean;
  instanceLost: {
    marker: string;
    previous: string;
    current: string;
  } | null;
  error: string | null;
  checkedAt: number;
};

export type CarrierRebindReport = {
  probe: {
    upgradeSupported: boolean;
    chunkedResponseFlush: boolean;
    requestStreaming: boolean;
    bufferingDetected: boolean;
    maxIdleSecs: number | null;
    maxRequestBytes: number | null;
  };
  decision: {
    mode: "full_duplex" | "half_duplex_chunked" | "dual_channel" | "short_poll" | string;
    reason: string;
    heartbeatSecs: number;
    maxFrameBytes: number;
  };
  persistent: boolean;
  fullDuplex: boolean;
  shortPoll: boolean;
  affinity: CarrierHealth["affinity"];
  metrics: CarrierHealth["metrics"];
};

export type TunnelSocksStartOptions = {
  bind?: string | null;
  windowMs?: number | null;
  allowedCidrs?: string[] | null;
  deniedCidrs?: string[] | null;
  username?: string | null;
  password?: string | null;
  bindHost?: string | null;
  authMaxFailures?: number | null;
  authWindowSecs?: number | null;
  authLockoutSecs?: number | null;
  authUsernameMaxFailures?: number | null;
  authBackoffBaseMs?: number | null;
  authBackoffMaxMs?: number | null;
  authGlobalMaxFailures?: number | null;
  bindAllowedCidrs?: string[] | null;
  bindDeniedCidrs?: string[] | null;
  bindPortMin?: number | null;
  bindPortMax?: number | null;
  bindIdleTimeoutSecs?: number | null;
  bindMaxPendingPeers?: number | null;
  bindCandidateTimeoutSecs?: number | null;
  udpIdleTimeoutSecs?: number | null;
  udpTargetIdleTimeoutSecs?: number | null;
  udpMaxTargets?: number | null;
  dnsCacheTtlSecs?: number | null;
  dnsNegativeCacheTtlSecs?: number | null;
  dnsPrefer?: string | null;
  dnsRoundRobin?: boolean | null;
  autoRebind?: boolean | null;
};

export type KgQuery = {
  nodeType?: string | null;
  track?: string | null;
  instanceScope?: string | null;
  status?: string | null;
  text?: string | null;
  limit?: number | null;
};

export type LedgerVerification = {
  ok: boolean;
  entries: number;
  firstInvalidSeq: number | null;
  message: string;
};

export type DefenseProfileView = {
  targetInstanceId: string;
  endpoint: string;
  profileHash: string;
  ttlSec: number;
  collectedAt: string;
  expiresAt: string;
  fresh: boolean;
  profile: {
    schemaVersion: number;
    tier: string;
    collectedAt: string;
    runtime: {
      family: string;
      version: string;
      sapi: string;
      arch: string;
      os: string;
    };
    defenses: {
      raspDetected: boolean;
      raspEvidence: string[];
      execHooked: boolean;
      fsWriteBlocked: boolean;
      readonlyRoot: boolean;
      fimDetected: boolean;
      seccompEnabled: boolean;
      containerDetected: boolean;
      edrDetected: boolean;
      edrEvidence: string[];
      unknownDefenseDetected: boolean;
      unknownEvidence: string[];
    };
    deceptionScore: number;
    deceptionEvidence: string[];
  };
};

// --- invoke 封装 ---

export const api = {
  dashboard: () => invoke<Dashboard>("dashboard"),
  createWorkspace: (input: {
    name: string;
    authorizationScope: string;
    expiresAt?: string | null;
  }) => invoke<Workspace>("create_workspace", { input }),
  updateWorkspace: (input: {
    id: string;
    name: string;
    authorizationScope: string;
    expiresAt?: string | null;
  }) => invoke<Workspace>("update_workspace", { input }),
  deleteWorkspace: (workspaceId: string) =>
    invoke<void>("delete_workspace", { workspaceId }),
  createShell: (input: {
    workspaceId: string;
    name: string;
    endpoint: string;
    runtime: string;
    protocolId: string;
    password?: string;
    confirmNetwork?: boolean;
    tags?: string[];
    protocolParams?: string;
  }) => invoke<ShellProfile>("create_shell", { input }),
  updateShell: (input: {
    id: string;
    name: string;
    endpoint: string;
    password?: string;
    tags?: string[];
    /** 协议参数（编码方式 / 盐 / session 开关）；省略 = 保持不变。 */
    protocolParams?: string;
  }) => invoke<ShellProfile>("update_shell", { input }),
  deleteShell: (shellId: string) => invoke<void>("delete_shell", { shellId }),
  listProtocols: () => invoke<ProtocolMeta[]>("list_protocols"),
  listPlugins: () => invoke<PluginManifest[]>("list_plugins"),
  listFeaturePlugins: () => invoke<FeatureManifest[]>("list_feature_plugins"),
  runFeaturePlugin: (
    sessionId: string,
    pluginId: string,
    params: Record<string, unknown>,
  ) => invoke<Record<string, unknown>>("run_feature_plugin", { sessionId, pluginId, params }),
  refreshShellStatus: () => invoke<ShellProfile[]>("refresh_shell_status"),
  installPlugin: (content: string) => invoke<void>("install_plugin", { content }),
  installNativePlugin: (sourcePath: string) =>
    invoke<void>("install_native_plugin", { sourcePath }),
  /** 安装 WASM 沙箱插件（需同目录下有 `<name>.wasm.json` 清单）。 */
  installWasmPlugin: (sourcePath: string) =>
    invoke<void>("install_wasm_plugin", { sourcePath }),
  uninstallPlugin: (pluginId: string) => invoke<void>("uninstall_plugin", { pluginId }),
  exportShells: () => invoke<string>("export_shells"),
  backupShells: (backupDir: string) => invoke<string>("backup_shells", { backupDir }),
  importShells: (payload: string, workspaceId: string) =>
    invoke<ImportResult>("import_shells", { payload, workspaceId }),
  readLocalFile: (path: string) => invoke<string>("read_local_file", { path }),
  encodeText: (text: string, encoding: string) =>
    invoke<string>("encode_text", { text, encoding }),
  batchUpdateShells: (
    ids: string[],
    tags?: string[],
    password?: string,
  ) => invoke<number>("batch_update_shells", { ids, tags, password }),
  httpSend: (
    request: {
      method: string;
      url: string;
      headers: [string, string][];
      body: string;
    },
    allowUnscoped?: boolean,
  ) => invoke<HttpSendResult>("http_send", { ...request, allowUnscoped: allowUnscoped ?? false }),
  listEncoders: () => invoke<[string, string][]>("list_encoders"),
  registerCustomEncoder: (stub: string) => invoke<void>("register_custom_encoder", { stub }),
  generateShell: (
    language: string,
    encoderId: string,
    password: string,
    session: boolean,
    salted: boolean,
    /** 传输形态（W2）：请求参数名 / 鉴权头名（仅 NATIVE 系列烘焙进 stub） */
    param?: string,
    header?: string,
  ) =>
    invoke<GenerateShellResult>("generate_shell", {
      language,
      encoderId,
      password,
      session,
      salted,
      param,
      header,
    }),
  listAudit: (filter: AuditFilter) => invoke<AuditPage>("list_audit", { filter }),
  writeLocalFile: (path: string, contentB64: string) =>
    invoke<void>("write_local_file", { path, contentB64 }),
  probeShell: (shellId: string) => invoke<ProbeResult>("probe_shell", { shellId }),
  testConnection: (
    endpoint: string,
    password: string,
    protocolId: string,
    protocolParams?: string,
    runtime?: string,
    allowUnscoped?: boolean,
  ) =>
    invoke<ProbeResult>("test_connection", {
      endpoint,
      password,
      protocolId,
      protocolParams,
      runtime,
      allowUnscoped: allowUnscoped ?? false,
    }),
  getSettings: () => invoke<AppSettings>("get_settings"),
  updateSettings: (input: AppSettings) => invoke<void>("update_settings", { input }),
  connectShell: (shellId: string) => invoke<ConnectResult>("connect_shell", { shellId }),
  // 单个 Shell 的完整配置（含密码）：只有编辑表单需要，列表接口一律发精简视图
  getShell: (shellId: string) => invoke<ShellProfile | null>("get_shell", { shellId }),
  // 精简列表（无密码）：目标选择器用
  listShellSummaries: () => invoke<ShellSummary[]>("list_shell_summaries"),
  // 服务端分页 + 过滤查询
  queryShells: (query: ShellQuery) => invoke<ShellPage>("query_shells", { query }),
  disconnectShell: (sessionId: string) => invoke<void>("disconnect_shell", { sessionId }),
  getSessionProbe: (sessionId: string) => invoke<ProbeResult>("get_session_probe", { sessionId }),
  startPty: (sessionId: string, callbackHost?: string | null) =>
    invoke<{ ptyId: string; port: number; callbackHost: string }>("start_pty_session", {
      sessionId,
      callbackHost: callbackHost ?? null,
    }),
  ptyWrite: (ptyId: string, dataB64: string) => invoke<void>("pty_write", { ptyId, dataB64 }),
  ptyRead: (ptyId: string) => invoke<{ data: string; closed: boolean; error?: string }>("pty_read", { ptyId }),
  ptyClose: (ptyId: string) => invoke<void>("pty_close", { ptyId }),
  listSessions: () => invoke<SessionInfo[]>("list_sessions"),
  /** W4 心跳：对全部活跃会话探活并返回最新状态（stale 表示掉线）。 */
  heartbeatSessions: () => invoke<SessionInfo[]>("heartbeat_sessions"),
  executeCommand: (sessionId: string, command: string) =>
    invoke<CommandOutput>("execute_command", { sessionId, command }),
  // --- 多跳代理链 ---
  proxyChainStart: (spec: {
    hops: Array<{
      shellId: string;
      host: string;
      port: number;
      username?: string;
      password?: string;
    }>;
    localPort: number;
    targetHost?: string | null;
    targetPort?: number | null;
  }) => invoke<ProxyChainInfo>("proxy_chain_start", { spec }),
  proxyChainStop: (chainId: string) => invoke<void>("proxy_chain_stop", { chainId }),
  proxyChainList: () => invoke<ProxyChainInfo[]>("proxy_chain_list"),

  // --- 批量与多目标编排 ---
  orchestrateRun: (spec: {
    shellIds: string[];
    op: Record<string, unknown>;
    concurrency: number;
    stopOnError: boolean;
    autoConnect: boolean;
    disconnectAfter: boolean;
  }) => invoke<OrchestrationReport>("orchestrate_run", { spec }),

  // --- 内存马（后渗透） ---
  memshellCapabilities: (sessionId: string) =>
    invoke<MemshellCapability[]>("memshell_capabilities", { sessionId }),
  memshellInstall: (
    sessionId: string,
    kind: string,
    options: {
      installDir?: string;
      triggerUrl?: string;
      fpmTarget?: string;
      scriptFilename?: string;
    },
  ) =>
    invoke<MemoryShell>("memshell_install", {
      sessionId,
      kind,
      installDir: options.installDir ?? null,
      triggerUrl: options.triggerUrl ?? null,
      fpmTarget: options.fpmTarget ?? null,
      scriptFilename: options.scriptFilename ?? null,
    }),
  memshellCheck: (handleId: string) => invoke<boolean>("memshell_check", { handleId }),
  memshellUninstall: (handleId: string) => invoke<string>("memshell_uninstall", { handleId }),
  memshellList: (workspaceId?: string, shellId?: string) =>
    invoke<MemoryShell[]>("memshell_list", { workspaceId, shellId }),
  memshellExec: (handleId: string, command: string) =>
    invoke<string>("memshell_exec", { handleId, command }),
  batchListDir: (sessionId: string, paths: string[]) =>
    invoke<Record<string, DirListing>>("batch_list_dir", { sessionId, paths }),
  listDir: (sessionId: string, path: string) =>
    invoke<DirListing>("list_dir", { sessionId, path }),
  readFile: (sessionId: string, path: string) =>
    invoke<FileContent>("read_file", { sessionId, path }),
  writeFile: (sessionId: string, path: string, contentB64: string) =>
    invoke<void>("write_file", { sessionId, path, contentB64 }),
  writeChunk: (sessionId: string, path: string, contentB64: string, offset: number) =>
    invoke<void>("write_chunk", { sessionId, path, contentB64, offset }),
  uploadFile: (sessionId: string, remotePath: string, contentB64: string) =>
    invoke<void>("upload_file", { sessionId, remotePath, contentB64 }),
  downloadFile: (sessionId: string, remotePath: string, localPath: string) =>
    invoke<TransferOutcome>("download_file", { sessionId, remotePath, localPath }),
  /** W4 断点续传：开始上传，返回续传偏移（null = 从头开始）。 */
  uploadBegin: (sessionId: string, remotePath: string, size: number, lastModified: number) =>
    invoke<number | null>("upload_begin", { sessionId, remotePath, size, lastModified }),
  /** W4 断点续传：上传完成，清除检查点。 */
  uploadFinish: (sessionId: string, remotePath: string) =>
    invoke<void>("upload_finish", { sessionId, remotePath }),
  deletePath: (sessionId: string, path: string) =>
    invoke<void>("delete_path", { sessionId, path }),
  renamePath: (sessionId: string, from: string, to: string) =>
    invoke<void>("rename_path", { sessionId, from, to }),
  createDir: (sessionId: string, path: string) =>
    invoke<void>("create_dir", { sessionId, path }),
  touchPath: (sessionId: string, path: string, timestamp: number) =>
    invoke<void>("touch_path", { sessionId, path, timestamp }),
  dbProbe: (sessionId: string, connection: DbConnection) =>
    invoke<DbProbeResult>("db_probe", { sessionId, connection }),
  dbQuery: (sessionId: string, connection: DbConnection, sql: string) =>
    invoke<DbQueryResult>("db_query", { sessionId, connection, sql }),
  listRequestLog: (endpoint?: string | null) =>
    invoke<RequestRecord[]>("list_request_log", { endpoint: endpoint ?? null }),
  clearRequestLog: () => invoke<void>("clear_request_log"),
  testProxyUpstream: (proxy?: string | null, timeoutSecs?: number | null, probeUrl?: string | null) =>
    invoke<ProxyTestResult>("test_proxy_upstream", {
      proxy: proxy ?? null,
      timeoutSecs: timeoutSecs ?? null,
      probeUrl: probeUrl ?? null,
    }),
  readChunk: (sessionId: string, path: string, offset: number, length: number) =>
    invoke<FileChunk>("read_chunk", { sessionId, path, offset, length }),

  // --- MCP 服务端 ---
  mcpStatus: () => invoke<McpStatus>("mcp_status"),
  mcpStart: () => invoke<McpStatus>("mcp_start"),
  mcpStop: () => invoke<McpStatus>("mcp_stop"),
  mcpRotateToken: () => invoke<string>("mcp_rotate_token"),
  mcpRecentCalls: (limit?: number) =>
    invoke<McpCallRecord[]>("mcp_recent_calls", { limit: limit ?? null }),
  mcpClearLog: () => invoke<void>("mcp_clear_log"),
  mcpPendingApprovals: () => invoke<McpPendingApproval[]>("mcp_pending_approvals"),
  runPlaybook: (yaml: string) => invoke<PlaybookReport>("run_playbook", { yaml }),
  // 会话录制 / 离线回放（S2）：key = `${protocolId}|${endpoint}`
  recordingStart: (key: string, path: string, protocolId: string) =>
    invoke<string>("recording_start", { key, path, protocolId }),
  recordingStop: (key: string) => invoke<string | null>("recording_stop", { key }),
  recordingStatus: () => invoke<string[]>("recording_status"),
  recordingReplay: (path: string) => invoke<unknown>("recording_replay", { path }),
  mcpResolveApproval: (id: string, approve: boolean) =>
    invoke<McpPendingApproval>("mcp_resolve_approval", { id, approve }),

  // --- P1 策略网关 / 账本 ---
  policyStatus: () => invoke<PolicyStatus>("policy_status"),
  policyPendingApprovals: () => invoke<PolicyApproval[]>("policy_pending_approvals"),
  policyResolveApproval: (id: string, approve: boolean, reason?: string) =>
    invoke<PolicyApproval>("policy_resolve_approval", {
      id,
      approve,
      reason: reason ?? null,
    }),
  policySetCircuit: (circuit: PolicyCircuitState) =>
    invoke<{ circuitState: PolicyCircuitState }>("policy_set_circuit", { circuit }),
  ledgerList: (limit?: number) =>
    invoke<LedgerEntry[]>("ledger_list", { limit: limit ?? null }),
  ledgerVerify: () => invoke<LedgerVerification>("ledger_verify"),

  // --- P2 防御画像 ---
  profileGet: (shellId: string) =>
    invoke<DefenseProfileView | null>("profile_get", { shellId }),
  profileProbe: (sessionId: string, tier?: string) =>
    invoke<DefenseProfileView>("profile_probe", { sessionId, tier: tier ?? null }),

  // --- P3 强类型原语 / 异步任务 ---
  opInvoke: (request: {
    op: string;
    sessionId?: string | null;
    params?: unknown;
    idempotencyKey?: string | null;
    asyncExec?: boolean;
  }) => invoke<OpEnvelope>("op_invoke", { request }),
  opJobList: (limit?: number) =>
    invoke<OpJob[]>("op_job_list", { limit: limit ?? null }),

  // --- P5 隧道载体与本地 SOCKS5 入口 ---
  tunnelOpen: (request: TunnelOpenRequest) =>
    invoke<TunnelSummary>("tunnel_open", { request }),
  tunnelList: () => invoke<TunnelSummary[]>("tunnel_list"),
  tunnelClose: (tunnelId: string) =>
    invoke<TunnelStats>("tunnel_close", { tunnelId }),
  tunnelForwardOnce: (
    tunnelId: string,
    target: string,
    payloadB64: string,
    maxMs?: number,
    autoRebind?: boolean | null,
  ) =>
    invoke<string>("tunnel_forward_once", {
      tunnelId,
      target,
      payloadB64,
      maxMs: maxMs ?? null,
      autoRebind: autoRebind ?? null,
    }),
  tunnelSocksStart: (
    tunnelId: string,
    options: TunnelSocksStartOptions = {},
  ) =>
    invoke<TunnelSocksInfo>("tunnel_socks_start", {
      tunnelId,
      bind: options.bind ?? null,
      windowMs: options.windowMs ?? null,
      allowedCidrs: options.allowedCidrs ?? null,
      deniedCidrs: options.deniedCidrs ?? null,
      username: options.username ?? null,
      password: options.password ?? null,
      bindHost: options.bindHost ?? null,
      authMaxFailures: options.authMaxFailures ?? null,
      authWindowSecs: options.authWindowSecs ?? null,
      authLockoutSecs: options.authLockoutSecs ?? null,
      authUsernameMaxFailures: options.authUsernameMaxFailures ?? null,
      authBackoffBaseMs: options.authBackoffBaseMs ?? null,
      authBackoffMaxMs: options.authBackoffMaxMs ?? null,
      authGlobalMaxFailures: options.authGlobalMaxFailures ?? null,
      bindAllowedCidrs: options.bindAllowedCidrs ?? null,
      bindDeniedCidrs: options.bindDeniedCidrs ?? null,
      bindPortMin: options.bindPortMin ?? null,
      bindPortMax: options.bindPortMax ?? null,
      bindIdleTimeoutSecs: options.bindIdleTimeoutSecs ?? null,
      bindMaxPendingPeers: options.bindMaxPendingPeers ?? null,
      bindCandidateTimeoutSecs: options.bindCandidateTimeoutSecs ?? null,
      udpIdleTimeoutSecs: options.udpIdleTimeoutSecs ?? null,
      udpTargetIdleTimeoutSecs: options.udpTargetIdleTimeoutSecs ?? null,
      udpMaxTargets: options.udpMaxTargets ?? null,
      dnsCacheTtlSecs: options.dnsCacheTtlSecs ?? null,
      dnsNegativeCacheTtlSecs: options.dnsNegativeCacheTtlSecs ?? null,
      dnsPrefer: options.dnsPrefer ?? null,
      dnsRoundRobin: options.dnsRoundRobin ?? null,
      autoRebind: options.autoRebind ?? null,
    }),
  tunnelSocksStop: (id: string) => invoke<void>("tunnel_socks_stop", { id }),
  tunnelSocksList: () => invoke<TunnelSocksInfo[]>("tunnel_socks_list"),
  tunnelSocksUnlock: (
    id: string,
    options: { sourceIp?: string | null; username?: string | null } = {},
  ) =>
    invoke<TunnelSocksUnlockResult>("tunnel_socks_unlock", {
      id,
      sourceIp: options.sourceIp ?? null,
      username: options.username ?? null,
    }),
  tunnelCarrierHealth: (tunnelId: string) =>
    invoke<CarrierHealth>("tunnel_carrier_health", { tunnelId }),
  tunnelCarrierRebind: (tunnelId: string) =>
    invoke<CarrierRebindReport>("tunnel_carrier_rebind", { tunnelId }),
  tunnelC2RelayStart: (
    tunnelId: string,
    options: {
      target: string;
      bind?: string | null;
      windowMs?: number | null;
      idleTimeoutSecs?: number | null;
      allowedCidrs?: string[] | null;
      deniedCidrs?: string[] | null;
      autoRebind?: boolean | null;
    },
  ) =>
    invoke<C2RelayInfo>("tunnel_c2_relay_start", {
      tunnelId,
      target: options.target,
      bind: options.bind ?? null,
      windowMs: options.windowMs ?? null,
      idleTimeoutSecs: options.idleTimeoutSecs ?? null,
      allowedCidrs: options.allowedCidrs ?? null,
      deniedCidrs: options.deniedCidrs ?? null,
      autoRebind: options.autoRebind ?? null,
    }),
  tunnelC2RelayStop: (id: string) => invoke<void>("tunnel_c2_relay_stop", { id }),
  tunnelC2RelayList: () => invoke<C2RelayInfo[]>("tunnel_c2_relay_list"),
  tunnelC2MailboxPut: (
    tunnelId: string,
    payloadB64: string,
    autoRebind?: boolean | null,
  ) =>
    invoke<{ tunnelId: string; id: number; bytes: number }>("tunnel_c2_mailbox_put", {
      tunnelId,
      payloadB64,
      autoRebind: autoRebind ?? null,
    }),
  tunnelC2MailboxGet: (
    tunnelId: string,
    afterId?: number | null,
    limit?: number | null,
    autoRebind?: boolean | null,
  ) =>
    invoke<C2MailboxBatch>("tunnel_c2_mailbox_get", {
      tunnelId,
      afterId: afterId ?? null,
      limit: limit ?? null,
      autoRebind: autoRebind ?? null,
    }),
  tunnelC2MailboxClear: (tunnelId: string, autoRebind?: boolean | null) =>
    invoke<{ tunnelId: string; ok: boolean }>("tunnel_c2_mailbox_clear", {
      tunnelId,
      autoRebind: autoRebind ?? null,
    }),

  // --- P7 目标知识图谱 ---
  kgQuery: (query: KgQuery) => invoke<KgGraph>("kg_query", { query }),
  kgStats: () => invoke<KgStats>("kg_stats"),
  kgApproveNode: (nodeId: string) =>
    invoke<KgNode>("kg_approve_node", { nodeId }),
  kgRejectHypothesis: (hypothesisId: string, reason: string) =>
    invoke<KgNode>("kg_reject_hypothesis", { hypothesisId, reason }),
  kgSubgraph: (nodeId: string, maxDepth?: number) =>
    invoke<KgGraph>("kg_subgraph", { nodeId, maxDepth: maxDepth ?? null }),
};

// --- Base64 工具（编辑器/上传下载用） ---

export const b64 = {
  encodeBytes(bytes: Uint8Array): string {
    // 分块拼接（每块 8KB），避免 4MB 级逐字节字符串追加卡顿主线程
    const CHUNK = 8192;
    let binary = "";
    for (let offset = 0; offset < bytes.length; offset += CHUNK) {
      const end = Math.min(offset + CHUNK, bytes.length);
      binary += String.fromCharCode(...bytes.subarray(offset, end));
    }
    return btoa(binary);
  },
  decodeBytes(value: string): Uint8Array {
    if (!value) return new Uint8Array();
    try {
      const clean = value.replace(/[\s\r\n]+/g, "");
      const binary = atob(clean);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
      return bytes;
    } catch {
      return new Uint8Array();
    }
  },
  decodeText(value: string, encoding: string = "utf-8"): string {
    try {
      const bytes = this.decodeBytes(value);
      return new TextDecoder(encoding, { fatal: false }).decode(bytes);
    } catch {
      return "";
    }
  },
  encodeText(value: string): string {
    return this.encodeBytes(new TextEncoder().encode(value));
  },
};

// --- 展示辅助 ---

export function shortTime(value?: string | null): string {
  if (!value) return "尚未连接";
  return new Intl.DateTimeFormat("zh-CN", {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  }).format(new Date(value));
}

export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
  return `${(bytes / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

/** 将任意错误值转成可读字符串（Tauri invoke 失败会返回字符串）。 */
export function errorText(cause: unknown): string {
  return typeof cause === "string" ? cause : String(cause);
}
