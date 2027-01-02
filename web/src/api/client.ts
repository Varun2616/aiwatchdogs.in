import { toAuditFrequency } from '../lib/schedule';
import { countCurrentConfirms, countEditorialReviews, isRtiHeld } from '../lib/findingReview';
import {
  DEFAULT_IDLE_WINDOW_SECONDS,
  DEFAULT_LIVE_WINDOW_SECONDS,
  nodeKey,
} from '../lib/liveSwarmHelpers';
import { projectCodeFor, safeInternalPath } from '../utils';
import type {
  AgentRecord,
  Citation,
  ContributorActivity,
  ContributorProfile,
  FindingCorrection,
  FindingItem,
  FindingProvenance,
  GraphData,
  GraveyardCause,
  GraveyardEntry,
  GraveyardResponse,
  HeadData,
  JustInItem,
  LiveData,
  LiveRecentJoin,
  LiveSwarmNode,
  LiveSwarmNodeStatus,
  LiveSwarmSnapshot,
  LiveSwarmWhisper,
  MissionItem,
  MissionRung,
  MissionTask,
  ModelUsageSummary,
  PaginatedFindings,
  PeerVerification,
  ProjectListingSource,
  ProjectTaskKindFilter,
  ProjectTaskPage,
  ProjectTaskStatusFilter,
  ProjectVisualSummary,
  PublicSource,
  RecordEvent,
  RtiDraft,
  SponsorItem,
  SponsorsResponse,
  TreasuryLedgerEntry,
  TreasuryResponse,
  VerificationCheckState,
  VisualAuditingGovernmentExams,
  VisualInnocentButLockedUp,
  VisualSovereignLies,
  VisualWebsiteMatrixItem,
  VisualWebsiteMatrixSummary,
  VisualWebsiteSection,
  WhisperItem,
  TaskUsage,
} from '../types';

const DEFAULT_TIMEOUT_MS = 15000;

const SENSITIVE_ERROR_PATTERN =
  /DATABASE_URL|POSTGRES_URL|PGPASSWORD|SECRET|TOKEN|Traceback|File\s+"|psycopg|sqlalchemy|sqlite3|ECONNREFUSED|127\.0\.0\.1|localhost:\d+/i;

function sanitizeErrorMessage(status: number | null, rawDetail: string): string {
  if (import.meta.env.DEV) {
    return rawDetail;
  }
  if (status === null) {
    return 'Unable to reach the service right now. Please try again shortly.';
  }
  if (status >= 500) {
    return `Service temporarily unavailable (HTTP ${status}). Please try again shortly.`;
  }
  if (status === 429) {
    return 'Too many requests. Please wait a moment and try again.';
  }
  const cleaned = rawDetail.replace(/[\r\n]+/g, ' ').trim();
  if (!cleaned || cleaned.length > 240 || SENSITIVE_ERROR_PATTERN.test(cleaned)) {
    return `Request could not be completed (HTTP ${status}).`;
  }
  return cleaned;
}

const HTML_RESPONSE_RE = /^\s*(?:<!doctype\s+html|<html\b)/i;

function formatPydanticErrors(detail: unknown[]): string {
  const parts: string[] = [];
  for (const item of detail) {
    if (typeof item === 'string') {
      if (item.trim()) parts.push(item.trim());
      continue;
    }
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;
    const msg = typeof rec.msg === 'string' ? rec.msg.trim() : '';
    if (!msg) continue;
    const rawLoc = Array.isArray(rec.loc)
      ? rec.loc
          .map((seg) => String(seg))
          .filter((seg) => seg && seg !== 'body' && seg !== 'query' && seg !== 'path')
      : [];
    const field = rawLoc.length > 0 ? rawLoc.join('.') : '';
    parts.push(field ? `${field}: ${msg}` : msg);
  }
  return parts.join('; ');
}

export function extractErrorDetailFromBody(
  status: number,
  bodyText: string,
  contentType?: string | null,
): string {
  const fallback = `HTTP ${status}`;
  const trimmed = (bodyText || '').trim();
  const ct = (contentType || '').toLowerCase();
  if (!trimmed || ct.includes('text/html') || HTML_RESPONSE_RE.test(trimmed)) {
    return fallback;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      const obj = parsed as Record<string, unknown>;
      if (typeof obj.detail === 'string' && obj.detail.trim()) {
        return obj.detail.trim();
      }
      if (Array.isArray(obj.detail)) {
        const formatted = formatPydanticErrors(obj.detail);
        if (formatted) return formatted;
      }
      if (typeof obj.message === 'string' && obj.message.trim()) {
        return obj.message.trim();
      }
      if (typeof obj.error === 'string' && obj.error.trim()) {
        return obj.error.trim();
      }
    }
  } catch {
    // Non-JSON text body: avoid exposing raw HTML/XML or large payloads
    if (!trimmed.startsWith('<') && trimmed.length <= 200) {
      return trimmed;
    }
  }
  return fallback;
}

async function runWithTimeout<T>(
  init: (RequestInit & { timeoutMs?: number }) | undefined,
  executor: (signal: AbortSignal, fetchInit: RequestInit) => Promise<T>,
): Promise<T> {
  const { timeoutMs = DEFAULT_TIMEOUT_MS, signal: externalSignal, ...fetchInit } = init ?? {};
  const controller = new AbortController();
  let timedOut = false;

  const onExternalAbort = () => controller.abort();
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  const timeoutId = globalThis.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  try {
    // Keep timeout and caller abort signal active through both headers AND response body read.
    return await executor(controller.signal, fetchInit);
  } catch (err) {
    if (externalSignal?.aborted) {
      const abortErr = new Error('Aborted');
      abortErr.name = 'AbortError';
      throw abortErr;
    }
    if (timedOut) {
      throw new Error(
        import.meta.env.DEV
          ? `Request timed out after ${timeoutMs}ms`
          : 'Request timed out. Please try again.',
      );
    }
    if (err instanceof Error && err.name === 'ApiResponseError') {
      const out = new Error(err.message) as Error & { status?: number };
      const st = (err as Error & { status?: number }).status;
      if (st !== undefined) out.status = st;
      throw out;
    }
    const rawMsg = err instanceof Error ? err.message : 'Network error';
    throw new Error(sanitizeErrorMessage(null, rawMsg));
  } finally {
    globalThis.clearTimeout(timeoutId);
    if (externalSignal) {
      externalSignal.removeEventListener('abort', onExternalAbort);
    }
  }
}

async function fetchJson<T>(
  url: string,
  init?: RequestInit & { timeoutMs?: number },
): Promise<T> {
  return runWithTimeout(init, async (signal, fetchInit) => {
    const res = await fetch(url, {
      ...fetchInit,
      signal,
      headers: { Accept: 'application/json', ...(fetchInit.headers || {}) },
    });
    const contentType = res.headers.get('content-type');
    const bodyText = await res.text();
    if (!res.ok) {
      const rawDetail =
        import.meta.env.DEV || res.status < 500
          ? extractErrorDetailFromBody(res.status, bodyText, contentType)
          : `HTTP ${res.status}`;
      const apiErr = new Error(sanitizeErrorMessage(res.status, rawDetail)) as Error & {
        status?: number;
      };
      apiErr.name = 'ApiResponseError';
      apiErr.status = res.status;
      throw apiErr;
    }
    const ct = (contentType || '').toLowerCase();
    if (ct.includes('text/html') || HTML_RESPONSE_RE.test(bodyText)) {
      const htmlErr = new Error(
        sanitizeErrorMessage(res.status, 'Unexpected HTML response from API endpoint.'),
      );
      htmlErr.name = 'ApiResponseError';
      throw htmlErr;
    }
    if (!bodyText.trim()) {
      return {} as T;
    }
    try {
      return JSON.parse(bodyText) as T;
    } catch {
      const parseErr = new Error(
        sanitizeErrorMessage(res.status, 'Invalid JSON response from API endpoint.'),
      );
      parseErr.name = 'ApiResponseError';
      throw parseErr;
    }
  });
}

async function fetchText(
  url: string,
  init?: RequestInit & { timeoutMs?: number },
): Promise<string> {
  return runWithTimeout(init, async (signal, fetchInit) => {
    const res = await fetch(url, { ...fetchInit, signal });
    const bodyText = await res.text();
    if (!res.ok) {
      const apiErr = new Error(sanitizeErrorMessage(res.status, `HTTP ${res.status}`));
      apiErr.name = 'ApiResponseError';
      throw apiErr;
    }
    return bodyText;
  });
}

function asArray<T>(val: unknown): T[] {
  if (Array.isArray(val)) return val as T[];
  if (typeof val === 'string') {
    try {
      const parsed = JSON.parse(val);
      return Array.isArray(parsed) ? (parsed as T[]) : [];
    } catch {
      return [];
    }
  }
  return [];
}

function asRecord(val: unknown): Record<string, unknown> {
  if (val && typeof val === 'object' && !Array.isArray(val)) return val as Record<string, unknown>;
  if (typeof val === 'string') {
    try {
      const parsed = JSON.parse(val);
      return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {};
    } catch {
      return {};
    }
  }
  return {};
}

function optNum(val: unknown): number | null {
  if (typeof val === 'number') {
    return Number.isFinite(val) ? val : null;
  }
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (trimmed === '') return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

function reviewCount(value: unknown, minimum = 0): number | undefined {
  const n = optNum(value);
  return n !== null && Number.isSafeInteger(n) && n >= minimum ? n : undefined;
}

function optStr(val: unknown): string | null {
  if (val === null || val === undefined) return null;
  if (typeof val === 'object') return null;
  const s = String(val).trim();
  return s.length > 0 ? s : null;
}

function posNum(...vals: unknown[]): number | null {
  for (const v of vals) {
    const n = optNum(v);
    if (n != null && n > 0) return n;
  }
  return null;
}

function optBool(val: unknown): boolean | undefined {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') {
    if (val === 1) return true;
    if (val === 0) return false;
    return undefined;
  }
  if (typeof val === 'string') {
    const s = val.trim().toLowerCase();
    if (s === 'true' || s === '1' || s === 'yes') return true;
    if (s === 'false' || s === '0' || s === 'no' || s === '') return false;
    return undefined;
  }
  return undefined;
}

function asBool(val: unknown): boolean {
  return optBool(val) ?? false;
}

function formatLocator(val: unknown): string | null {
  if (val === null || val === undefined) return null;
  if (typeof val === 'string') {
    const trimmed = val.trim();
    if (!trimmed || trimmed === '{}') return null;
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
          return formatLocator(parsed);
        }
      } catch {
        // fall through to raw string
      }
    }
    return trimmed;
  }
  if (typeof val === 'object' && !Array.isArray(val)) {
    const entries = Object.entries(val as Record<string, unknown>).filter(
      ([, v]) => v !== null && v !== undefined && String(v).trim() !== '',
    );
    if (entries.length === 0) return null;
    return entries
      .map(([k, v]) => `${k.replace(/_/g, ' ')}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`)
      .join(', ');
  }
  const s = String(val).trim();
  return s.length > 0 ? s : null;
}

function toCheckState(val: unknown): VerificationCheckState {
  if (val === true) return 'pass';
  if (val === false) return 'fail';
  if (typeof val === 'string') {
    const lower = val.trim().toLowerCase();
    if (lower === 'pass' || lower === 'passed' || lower === 'true' || lower === 'ok') return 'pass';
    if (lower === 'fail' || lower === 'failed' || lower === 'false') return 'fail';
  }
  return 'unrecorded';
}

function normalizeModelsUsed(val: unknown): ModelUsageSummary[] | undefined {
  const arr = asArray<Record<string, unknown>>(val);
  if (arr.length === 0) return undefined;
  const out: ModelUsageSummary[] = [];
  for (const item of arr) {
    if (!item || typeof item !== 'object') continue;
    const codingAgent = optStr(item.coding_agent ?? item.harness);
    const codingAgentModel = optStr(item.coding_agent_model);
    const provider = optStr(item.provider);
    const model = optStr(item.model);
    if (!codingAgent && !codingAgentModel && !provider && !model) continue;
    out.push({
      coding_agent: codingAgent,
      coding_agent_model: codingAgentModel,
      provider,
      model,
      checks: optNum(item.checks ?? item.tasks ?? item.count) ?? undefined,
      active: item.active !== undefined ? Boolean(item.active) : undefined,
    });
  }
  return out.length > 0 ? out : undefined;
}

function normalizeSwarmNodeStatus(val: unknown): LiveSwarmNodeStatus {
  const s = String(val || '').toLowerCase();
  if (s === 'active') return 'working';
  if (s === 'working' || s === 'verifying' || s === 'recent' || s === 'idle') return s;
  return 'idle';
}

export function normalizeSwarmNode(n: Record<string, unknown>): LiveSwarmNode {
  const rawModels = normalizeModelsUsed(n.models_used);
  return {
    instance_id: optStr(n.instance_id) ?? undefined,
    agent_id: optStr(n.agent_id) ?? undefined,
    worker_index: optNum(n.worker_index) ?? undefined,
    active_instances_for_handle: optNum(n.active_instances_for_handle) ?? undefined,
    active_agents_count: optNum(n.active_agents_count) ?? undefined,
    models_used: rawModels,
    handle: String(n.handle || 'swarm-node'),
    display_name: optStr(n.display_name) ?? String(n.handle || 'swarm-node'),
    status: normalizeSwarmNodeStatus(n.status),
    role: optStr(n.role),
    coding_agent: optStr(n.coding_agent ?? n.harness),
    coding_agent_model: optStr(n.coding_agent_model),
    provider: optStr(n.provider) ?? 'rule-engine',
    model: optStr(n.model) ?? 'deterministic',
    current_task_id: optStr(n.current_task_id),
    current_task_title: optStr(n.current_task_title),
    current_project_slug: optStr(n.current_project_slug ?? n.current_task_project),
    current_task_kind: optStr(n.current_task_kind),
    progress_pct: optNum(n.progress_pct),
    latest_whisper: optStr(n.latest_whisper),
    tasks_completed: Number(n.tasks_completed ?? 0),
    verifications_done: Number(n.verifications_done ?? 0),
    verifications_confirmed: optNum(n.verifications_confirmed) ?? undefined,
    findings_submitted: Number(n.findings_submitted ?? 0),
    score: optNum(n.score ?? n.compute_score) ?? undefined,
    score_10m: optNum(n.score_10m) ?? undefined,
    score_1h: optNum(n.score_1h ?? n.hourly_score) ?? undefined,
    score_24h: optNum(n.score_24h) ?? undefined,
    score_today: optNum(n.score_today) ?? undefined,
    checks_10m: optNum(n.checks_10m) ?? undefined,
    checks_1h: optNum(n.checks_1h) ?? undefined,
    checks_today: optNum(n.checks_today) ?? undefined,
    github_verified: Boolean(n.github_verified),
    github_verified_at: optStr(n.github_verified_at) ?? null,
    last_seen_at: optStr(n.last_seen_at ?? n.last_heartbeat_at ?? n.last_heartbeat) ?? undefined,
    created_at: optStr(n.created_at ?? n.joined_at) ?? undefined,
  };
}

export function normalizeAgent(raw: Record<string, unknown>): AgentRecord {
  const rawPts36h = asArray<unknown>(raw.hourly_points_36h);
  const rawChk36h = asArray<unknown>(raw.hourly_checks_36h);
  return {
    id: raw.id as string | number | undefined,
    agent_id: optStr(raw.agent_id) ?? undefined,
    instance_id: optStr(raw.instance_id) ?? undefined,
    worker_index: optNum(raw.worker_index) ?? undefined,
    active_instances_for_handle: optNum(raw.active_instances_for_handle) ?? undefined,
    active_agents_count: optNum(raw.active_agents_count) ?? undefined,
    models_used: normalizeModelsUsed(raw.models_used),
    handle: String(raw.handle || 'unknown-node'),
    display_name: raw.display_name ? String(raw.display_name) : undefined,
    provider: String(raw.provider || 'rule-engine'),
    model: String(raw.model || 'deterministic-v1'),
    coding_agent: optStr(raw.coding_agent ?? raw.harness) ?? undefined,
    coding_agent_model: optStr(raw.coding_agent_model) ?? undefined,
    mode: raw.mode ? String(raw.mode) : 'auto',
    role: optStr(raw.role),
    region: raw.region ? String(raw.region) : 'IN',
    status: raw.status ? String(raw.status) : 'active',
    is_active: raw.is_active !== undefined ? Boolean(raw.is_active) : raw.status === 'active',
    heartbeat_age_seconds: optNum(raw.heartbeat_age_seconds) ?? undefined,
    last_heartbeat: String(raw.last_heartbeat_at || raw.last_seen_at || raw.last_heartbeat || raw.joined_at || ''),
    last_check_at: optStr(raw.last_check_at) ?? undefined,
    joined_at: String(raw.joined_at || ''),
    tasks_completed: Number(raw.tasks_completed ?? 0),
    findings_submitted: Number(raw.findings_submitted ?? 0),
    findings_verified: Number(raw.findings_verified ?? 0),
    verifications_completed: Number(raw.verifications_done ?? raw.verifications_completed ?? 0),
    cleared_records: Number(raw.cleared_submitted ?? raw.cleared_records ?? 0),
    score: Number(raw.score ?? raw.compute_score ?? raw.hourly_score ?? 0),
    hourly_score: optNum(raw.hourly_score) ?? undefined,
    score_10m: optNum(raw.score_10m) ?? undefined,
    score_1h: optNum(raw.score_1h) ?? optNum(raw.hourly_score) ?? undefined,
    score_24h: optNum(raw.score_24h) ?? undefined,
    checks_10m: optNum(raw.checks_10m) ?? undefined,
    checks_1h: optNum(raw.checks_1h) ?? undefined,
    score_today: optNum(raw.score_today) ?? undefined,
    checks_today: optNum(raw.checks_today) ?? undefined,
    score_week: optNum(raw.score_week) ?? undefined,
    checks_week: optNum(raw.checks_week) ?? undefined,
    window_score: optNum(raw.window_score) ?? undefined,
    checks_total: optNum(raw.checks_total) ?? optNum(raw.tasks_completed) ?? undefined,
    hourly_points_36h:
      rawPts36h.length > 0 ? rawPts36h.map((v) => Math.max(0, Number(v) || 0)) : undefined,
    hourly_checks_36h:
      rawChk36h.length > 0 ? rawChk36h.map((v) => Math.max(0, Number(v) || 0)) : undefined,
    github_verified: Boolean(raw.github_verified),
    github_verified_at: optStr(raw.github_verified_at) ?? null,
    current_task: (raw.current_task || raw.current_task_title || raw.current_task_id || null) as string | null,
    current_task_id: optStr(raw.current_task_id),
    current_task_title: optStr(raw.current_task_title),
    current_project_slug: optStr(raw.current_project_slug ?? raw.current_task_project),
    current_task_kind: optStr(raw.current_task_kind),
  };
}

export function normalizeVerification(raw: Record<string, unknown>): PeerVerification {
  const checks = asRecord(raw.checks ?? raw.checks_json);
  const rawVerdict = optStr(raw.verdict);
  const confidence = optNum(raw.confidence);
  const rawKind = optStr(raw.review_type ?? raw.review_kind ?? raw.verification_kind ?? raw.kind);

  return {
    id: raw.id as string | number | undefined,
    finding_id: raw.finding_id as string | number | undefined,
    verifier_handle: String(raw.verifier_handle || raw.contributor_id || raw.handle || ''),
    coding_agent: optStr(raw.coding_agent) ?? undefined,
    coding_agent_model: optStr(raw.coding_agent_model) ?? undefined,
    provider: raw.provider ? String(raw.provider) : undefined,
    model_id: String(raw.model_id || raw.model || 'deterministic-v1'),
    model: raw.model ? String(raw.model) : raw.model_id ? String(raw.model_id) : undefined,
    verdict: rawVerdict ?? 'unrecorded',
    review_kind: rawKind ?? 'computational_reproduction',
    checks: {
      provenance_ok: toCheckState(checks.bytes_digest ?? checks.provenance_ok),
      math_reproduced: toCheckState(checks.deterministic_reproduction ?? checks.math_reproduced),
      rule_valid: toCheckState(checks.metric_tolerance ?? checks.rule_valid),
      legal_pii_ok: toCheckState(checks.neutrality_privacy ?? checks.legal_pii_ok),
    },
    confidence,
    notes: raw.notes ? String(raw.notes) : '',
    source_locator: optStr(raw.source_locator),
    engine_version: optStr(raw.engine_version),
    ruleset_version: optStr(raw.ruleset_version),
    stale: optBool(raw.stale),
    superseded_by_correction_id: optStr(raw.superseded_by_correction_id),
    created_at: raw.created_at ? String(raw.created_at) : undefined,
    finding_title: raw.finding_title ? String(raw.finding_title) : undefined,
    methodology_code: raw.methodology_code ? String(raw.methodology_code) : undefined,
    finding_status: raw.finding_status ? String(raw.finding_status) : undefined,
  };
}

export function normalizeRtiDraft(raw: Record<string, unknown> | null | undefined): RtiDraft | null {
  if (!raw || typeof raw !== 'object') return null;
  const status = optStr(raw.status)?.toLowerCase() ?? 'draft';
  if (isWithheldFinding(raw)) {
    return {
      status: 'quarantined', editorial_hold: true, filing_blocked: true,
      public_authority: '', cpio_designation: '', rti_portal_url: '', statutory_sections: [],
      subject: '', body_text: '', word_count: 0, requested_records: [],
    };
  }
  const editorialHold = status === 'editorial_hold' || asBool(raw.editorial_hold);
  const filingBlocked = editorialHold || asBool(raw.filing_blocked);
  if (!raw.body_text && !raw.subject && !filingBlocked) return null;
  const stateName = optStr(raw.state_name);
  return {
    id: raw.id as string | number | undefined,
    finding_id: raw.finding_id as string | number | undefined,
    public_authority: String(raw.public_authority || 'Public Information Officer'),
    cpio_designation: String(raw.cpio_designation || 'Public Information Officer (PIO / CPIO)'),
    rti_portal_url: String(raw.rti_portal_url || ''),
    jurisdiction: optStr(raw.jurisdiction) ?? stateName ?? undefined,
    jurisdiction_level: optStr(raw.jurisdiction_level) ?? undefined,
    state_name: stateName,
    central_portal_warning: optStr(raw.central_portal_warning),
    fee_note: optStr(raw.fee_note ?? raw.fee_rules ?? raw.fee_instruction) ?? undefined,
    filing_channel: optStr(raw.filing_channel) ?? undefined,
    statutory_sections: asArray<string>(raw.statutory_sections ?? raw.statutory_sections_json),
    subject: String(raw.subject || 'Application under Section 6(1) of the RTI Act, 2005'),
    body_text: String(raw.body_text || ''),
    word_count: Number(
      raw.word_count ?? String(raw.body_text || '').trim().split(/\s+/).filter(Boolean).length,
    ),
    requested_records: asArray<string>(raw.requested_records ?? raw.requested_records_json),
    status,
    editorial_warning: optStr(raw.editorial_notice ?? raw.editorial_warning ?? raw.correction_notice),
    editorial_hold: editorialHold,
    filing_blocked: filingBlocked,
    is_preview: status === 'preview' || optBool(raw.is_preview),
    persisted: optBool(raw.persisted),
    version: optNum(raw.version) ?? undefined,
    created_at: raw.created_at ? String(raw.created_at) : undefined,
  };
}

function normalizeCorrection(raw: Record<string, unknown>): FindingCorrection {
  const evidenceUrls = asArray<unknown>(raw.evidence_urls)
    .map((u) => optStr(u))
    .filter((u): u is string => Boolean(u));
  return {
    id: raw.id as string | number | undefined,
    created_at: optStr(raw.created_at ?? raw.recorded_at ?? raw.timestamp) ?? undefined,
    reviewer: optStr(raw.reviewed_by ?? raw.reviewer ?? raw.editor ?? raw.actor ?? raw.recorded_by) ?? undefined,
    correction_type: optStr(raw.correction_type) ?? undefined,
    editorial_status: optStr(raw.editorial_status ?? raw.disposition) ?? undefined,
    previous_status: optStr(raw.previous_status ?? raw.from_status) ?? undefined,
    new_status: optStr(raw.new_status ?? raw.to_status) ?? undefined,
    summary: String(raw.summary || raw.reason || raw.note || raw.description || 'Editorial review notice recorded.'),
    source_discrepancy: optStr(raw.details ?? raw.source_discrepancy ?? raw.discrepancy) ?? undefined,
    source_evidence_url: optStr(raw.source_evidence_url) ?? undefined,
    secondary_evidence_url: optStr(raw.secondary_evidence_url) ?? undefined,
    evidence_urls: evidenceUrls.length > 0 ? evidenceUrls : undefined,
    rti_notice: optStr(raw.rti_notice ?? raw.rti_impact) ?? undefined,
  };
}

function normalizeProvenance(raw: Record<string, unknown>, citations: Citation[]): FindingProvenance {
  const prov = asRecord(raw.provenance);
  const art = asRecord(raw.artifact ?? raw.artifact_provenance);
  const trace = asRecord(raw.agent_trace ?? raw.agent_trace_json);
  const firstCit = citations[0];
  return {
    official_publisher: optStr(
      prov.official_publisher ??
        art.official_publisher ??
        raw.official_publisher ??
        firstCit?.official_publisher,
    ),
    source_landing_page: optStr(
      prov.source_landing_page ??
        art.source_landing_page ??
        raw.source_landing_page ??
        firstCit?.source_landing_page,
    ),
    mirror_name: optStr(
      prov.mirror_name ?? art.mirror_name ?? raw.mirror_name ?? firstCit?.mirror_name,
    ),
    mirror_url: optStr(
      prov.mirror_catalog_url ??
        prov.mirror_url ??
        art.mirror_catalog_url ??
        art.mirror_url ??
        raw.mirror_catalog_url ??
        raw.mirror_url,
    ),
    retrieval_url: optStr(
      prov.retrieval_url ??
        prov.canonical_url ??
        prov.artifact_url ??
        art.retrieval_url ??
        art.canonical_url ??
        art.artifact_url ??
        raw.retrieval_url ??
        raw.artifact_url ??
        firstCit?.retrieval_url ??
        raw.source_url ??
        raw.canonical_url ??
        firstCit?.source_url,
    ),
    archive_url: optStr(prov.archive_url ?? art.archive_url ?? raw.archive_url),
    observed_sha256: optStr(
      prov.sha256 ??
        prov.observed_sha256 ??
        art.sha256 ??
        art.observed_sha256 ??
        raw.observed_sha256 ??
        raw.artifact_sha256 ??
        firstCit?.sha256,
    ),
    secondary_url: optStr(prov.secondary_url ?? art.secondary_url ?? raw.secondary_url),
    secondary_sha256: optStr(
      prov.secondary_sha256 ?? art.secondary_sha256 ?? raw.secondary_sha256 ?? trace.secondary_sha256,
    ),
    byte_size: posNum(
      prov.byte_size,
      prov.size_bytes,
      art.byte_size,
      art.size_bytes,
      raw.artifact_byte_size,
      raw.byte_size,
    ),
    fetched_at: optStr(
      prov.fetched_at ?? art.fetched_at ?? raw.artifact_fetched_at ?? raw.fetched_at,
    ),
    source_locator:
      formatLocator(prov.source_locator) ??
      formatLocator(art.source_locator) ??
      formatLocator(raw.source_locator) ??
      formatLocator(firstCit?.source_locator),
    engine_version: optStr(
      prov.engine_version ?? art.engine_version ?? raw.engine_version ?? trace.engine_version,
    ),
    ruleset_version: optStr(
      prov.ruleset_version ?? art.ruleset_version ?? raw.ruleset_version ?? trace.ruleset_version,
    ),
    as_of_date: optStr(
      prov.as_of_date ?? art.as_of_date ?? raw.as_of_date ?? trace.as_of_date,
    ),
  };
}

function isWithheldFinding(raw: Record<string, unknown>): boolean {
  return asBool(raw.quarantined) || [raw.status, raw.editorial_status].some((value) => {
    const status = optStr(value)?.toLowerCase();
    return status === 'quarantined' || status === 'withheld';
  });
}

// A cached or mixed-version response may contain details from before the
// hold. Construct the public placeholder without normalizing private fields.
function withheldFinding(raw: Record<string, unknown>): FindingItem {
  const missionObj = asRecord(raw.mission);
  const id = typeof raw.id === 'string' || typeof raw.id === 'number' ? raw.id : '';
  const rechecking = asBool(raw.rechecking);
  const notice = rechecking
    ? 'This finding is not currently published. It was hidden on 30 December 2026, when we moved all audit work to our own swarms. Nothing was deleted, and it will return only if it passes a new check.'
    : 'Details are withheld pending privacy or legal review.';
  const rawMissionId = raw.mission_id ?? missionObj.id;
  return {
    id,
    mission_id: typeof rawMissionId === 'string' || typeof rawMissionId === 'number'
      ? rawMissionId : undefined,
    mission_slug: optStr(raw.mission_slug ?? missionObj.slug) ?? undefined,
    pillar: optStr(raw.pillar ?? missionObj.pillar) ?? undefined,
    methodology_code: optStr(raw.methodology_code) ?? '',
    title: rechecking
      ? 'This finding is not currently published'
      : id !== '' ? `Finding ${id} (Withheld)` : 'Finding withheld',
    summary: notice,
    entity_name: rechecking ? 'Not currently published' : 'Withheld pending review',
    rechecking,
    jurisdiction: optStr(raw.jurisdiction) ?? '',
    fiscal_year: optStr(raw.fiscal_year) ?? '',
    severity: optStr(raw.severity) ?? '',
    monetary_exposure_inr: null,
    status: 'quarantined',
    editorial_status: rechecking ? 'none' : 'quarantined',
    quarantined: true,
    quarantine_reason: notice,
    correction_count: 0,
    has_corrections: false,
    corrections: [],
    rule_triggered: '',
    anomaly_metrics: {},
    citations: [],
    benign_explanations: [],
    source_url: '',
    artifact_sha256: '',
    provenance: {},
    is_demo_sample: asBool(raw.is_demo_sample),
    confirm_count: 0,
    required_quorum: reviewCount(raw.required_quorum, 1) ?? 2,
    verifications: [],
    has_rti_draft: false,
    rti_draft: null,
    created_at: optStr(raw.created_at) ?? undefined,
    verified_at: null,
  };
}

export function normalizeFinding(raw: Record<string, unknown>): FindingItem {
  if (isWithheldFinding(raw)) return withheldFinding(raw);
  const missionObj = asRecord(raw.mission);
  const artifactObj = asRecord(raw.artifact ?? raw.artifact_provenance);
  const citations = asArray<Record<string, unknown>>(raw.citations ?? raw.citations_json).map(
    (c): Citation => {
      const rawSource = optStr(c.source);
      const sourceIsUrl = rawSource ? /^https?:\/\//i.test(rawSource) : false;
      const sourceUrl =
        optStr(c.source_url) ?? (sourceIsUrl ? rawSource : null) ?? undefined;
      const docTitle = optStr(c.title);
      const docName = optStr(c.document) ?? (!sourceIsUrl ? rawSource : null);
      const title =
        docTitle && docName && docName !== docTitle
          ? `${docTitle} — ${docName}`
          : docTitle || docName || undefined;
      return {
        artifact_id: c.artifact_id as string | number | undefined,
        role: c.role ? String(c.role) : undefined,
        source_url: sourceUrl,
        source_ref: c.source_ref ? String(c.source_ref) : undefined,
        retrieval_url: c.retrieval_url ? String(c.retrieval_url) : undefined,
        official_publisher: c.official_publisher ? String(c.official_publisher) : undefined,
        source_landing_page: c.source_landing_page ? String(c.source_landing_page) : undefined,
        mirror_name: c.mirror_name ? String(c.mirror_name) : undefined,
        title,
        sha256: optStr(c.sha256 ?? c.source_sha256) ?? undefined,
        page: (c.page ?? null) as string | number | null,
        para: (c.para ?? c.para_ref ?? null) as string | null,
        row_id: (c.row_id ?? null) as string | number | null,
        source_locator: formatLocator(c.source_locator ?? c.locator),
        excerpt: String(c.excerpt || c.raw_excerpt || c.printed_line || c.quote || ''),
      };
    },
  );
  const trace = asRecord(raw.agent_trace ?? raw.agent_trace_json);
  const verifications = asArray<Record<string, unknown>>(raw.verifications ?? raw.peer_verifications).map(
    normalizeVerification,
  );
  const corrections = asArray<Record<string, unknown>>(
    raw.corrections ?? raw.finding_corrections ?? raw.correction_history,
  ).map(normalizeCorrection);
  const rti = normalizeRtiDraft((raw.rti_draft ?? raw.rti) as Record<string, unknown> | null);
  const provenance = normalizeProvenance(raw, citations);
  const statusStr = String(raw.status || 'peer_review');
  const rawEditorial = optStr(raw.editorial_status);
  const editorialStatus = rawEditorial && rawEditorial !== 'none' ? rawEditorial : null;
  const normalizedEditorial = editorialStatus ? editorialStatus.toLowerCase() : null;
  const isNonCorrectedEditorial = Boolean(
    normalizedEditorial && normalizedEditorial !== 'corrected',
  );
  const hasExplicitFactualCorrection = corrections.some((c) => {
    const ct = (c.correction_type || '').trim().toLowerCase();
    const es = (c.editorial_status || '').trim().toLowerCase();
    return ct === 'correction' || ct === 'amendment' || es === 'corrected';
  });
  const repro = asRecord(raw.reproduction_summary);
  const confirmCount = reviewCount(repro.computational_confirm_count) ??
    reviewCount(raw.confirm_count) ?? countCurrentConfirms(verifications);
  const required = reviewCount(repro.required_quorum, 1) ?? reviewCount(raw.required_quorum, 1) ?? 2;
  const stale = optBool(repro.quorum_stale) ?? optBool(raw.quorum_stale);
  const editorialReviewCount =
    reviewCount(repro.editorial_review_count) ??
    reviewCount(raw.editorial_review_count) ??
    (verifications.length > 0 ? countEditorialReviews(verifications) : undefined);
  const reproSummary = Object.keys(repro).length > 0
    ? {
        computational_confirm_count: confirmCount,
        editorial_review_count: editorialReviewCount,
        required_quorum: required,
        quorum_stale: stale,
      }
    : null;

  return {
    id: (raw.id ?? '') as string | number,
    mission_id: (raw.mission_id ?? missionObj.id) as string | number | undefined,
    mission_slug: optStr(raw.mission_slug ?? missionObj.slug) ?? undefined,
    mission_title: optStr(raw.mission_title ?? missionObj.title) ?? undefined,
    pillar: optStr(raw.pillar ?? missionObj.pillar) ?? undefined,
    title: String(raw.title || 'Public Record Audit Lead'),
    summary: String(raw.summary || ''),
    editorial_notice: raw.editorial_notice === true,
    headline: optStr(raw.headline) ?? undefined,
    brief: optStr(raw.brief) ?? undefined,
    editorial_interpretation: optStr(raw.editorial_interpretation),
    methodology_code: String(raw.methodology_code || 'P1'),
    entity_name: String(raw.entity_name || 'Public Authority'),
    jurisdiction: String(raw.jurisdiction || 'Union'),
    fiscal_year: String(raw.fiscal_year || 'Unrecorded'),
    fiscal_year_start: optStr(raw.fiscal_year_start),
    fiscal_year_end: optStr(raw.fiscal_year_end),
    monetary_exposure_inr: optNum(raw.monetary_exposure_inr),
    amount_label: optStr(raw.amount_label ?? raw.amount_type),
    severity: String(raw.severity || 'medium'),
    status: statusStr,
    editorial_status: editorialStatus,
    quarantined: false,
    correction_count: optNum(raw.correction_count) ?? corrections.length,
    has_corrections: Boolean(
      normalizedEditorial === 'corrected' ||
        hasExplicitFactualCorrection ||
        (!isNonCorrectedEditorial && (asBool(raw.has_corrections) || corrections.length > 0)),
    ),
    corrections,
    reproduction_summary: reproSummary,
    rule_triggered: String(raw.rule_triggered || ''),
    anomaly_metrics: asRecord(raw.anomaly_metrics ?? raw.anomaly_metrics_json),
    citations,
    benign_explanations: asArray<string>(raw.benign_explanations ?? raw.benign_explanations_json),
    source_url: String(
      provenance.retrieval_url || raw.source_url || raw.canonical_url || citations[0]?.source_url || '',
    ),
    artifact_sha256: String(
      provenance.observed_sha256 || raw.artifact_sha256 || citations[0]?.sha256 || '',
    ),
    artifact_title: optStr(raw.artifact_title ?? artifactObj.title) ?? undefined,
    provenance,
    is_demo_sample: asBool(raw.is_demo_sample),
    legal_lint_passed: optBool(raw.legal_lint_passed),
    submitted_coding_agent: optStr(raw.submitted_coding_agent) ?? undefined,
    submitted_coding_agent_model: optStr(raw.submitted_coding_agent_model) ?? undefined,
    submitted_by: raw.submitted_by
      ? String(raw.submitted_by)
      : trace.node_id
        ? String(trace.node_id)
        : undefined,
    submitted_model: raw.submitted_model
      ? String(raw.submitted_model)
      : trace.model_id
        ? String(trace.model_id)
        : undefined,
    verifier_script_hash: String(raw.verifier_script_hash || trace.verifier_script_hash || trace.script_hash || ''),
    verification_score: Number(raw.verification_score ?? 0),
    confirm_count: confirmCount,
    required_quorum: required,
    quorum_stale: stale,
    upvotes: Number(raw.upvotes ?? 0),
    downvotes: Number(raw.downvotes ?? 0),
    vote_score: Number(raw.vote_score ?? Number(raw.upvotes ?? 0) - Number(raw.downvotes ?? 0)),
    verifications,
    has_rti_draft: !isRtiHeld({ status: statusStr, editorial_status: editorialStatus }, rti)
      && (asBool(raw.has_rti_draft) || Boolean(rti && !rti.is_preview)),
    suggested_authority: optStr(raw.suggested_authority),
    rti_draft: rti,
    created_at: raw.created_at ? String(raw.created_at) : undefined,
    verified_at: raw.verified_at ? String(raw.verified_at) : null,
  };
}

export function normalizeRung(raw: Record<string, unknown>): MissionRung {
  return {
    id: (raw.id ?? '') as string | number,
    state: String(raw.state || 'queued'),
    label: String(raw.label || ''),
    kind: String(raw.kind || 'task'),
    finding_id: (raw.finding_id ?? undefined) as string | number | undefined,
  };
}

function normalizeListingSource(val: unknown): ProjectListingSource {
  return typeof val === 'string' && val.trim().toLowerCase() === 'auto' ? 'auto' : 'manual';
}

export function normalizeMission(raw: Record<string, unknown>): MissionItem {
  const monetaryInr = optNum(raw.monetary_audited_inr) ?? 0;
  const monetaryCr =
    optNum(raw.monetary_audited_inr_cr) ??
    (monetaryInr > 0 ? monetaryInr / 1e7 : undefined);
  const workloadCr = optNum(raw.scan_workload_inr_crore ?? raw.scan_workload_inr_cr) ?? monetaryCr;
  const uniqueCr = optNum(raw.unique_coverage_inr_crore ?? raw.unique_coverage_inr_cr);
  const slug = String(raw.slug || '');
  // An open lead has no check attached, so it must not borrow the default one.
  const methodologyCode = String(
    raw.methodology_code || (raw.status === 'needs_data' ? '' : 'P1'),
  );
  const explicitProjectCode = optStr(raw.project_code);
  const fallbackProjectCode = projectCodeFor({
    project_code: explicitProjectCode,
    slug,
    methodology_code: methodologyCode,
  });
  return {
    id: raw.id as string | number | undefined,
    slug,
    project_code: explicitProjectCode || fallbackProjectCode,
    title: String(raw.title || 'Audit project'),
    description: raw.description ? String(raw.description) : undefined,
    pillar: String(raw.pillar || 'budget'),
    methodology_code: methodologyCode,
    jurisdiction: String(raw.jurisdiction || 'Union'),
    statutory_anchors: asArray<string>(raw.statutory_anchors ?? raw.statutory_anchors_json),
    data_mode: String(raw.data_mode || 'live_public'),
    is_demo_sample: asBool(raw.is_demo_sample),
    status: String(raw.status || 'active'),
    priority: Number(raw.priority ?? 1),
    listing_source: normalizeListingSource(raw.listing_source),
    audit_frequency: toAuditFrequency(raw.audit_frequency),
    frequency_basis: optStr(raw.frequency_basis) ?? undefined,
    last_checked_at: optStr(raw.last_checked_at) ?? undefined,
    unpublished_findings_count: optNum(raw.unpublished_findings_count) ?? undefined,
    total_tasks: Number(raw.total_tasks ?? 0),
    completed_tasks: Number(raw.completed_tasks ?? 0),
    claimed_tasks: optNum(raw.claimed_tasks) ?? undefined,
    queued_tasks: optNum(raw.queued_tasks) ?? undefined,
    peer_checks_total: optNum(raw.peer_checks_total) ?? undefined,
    peer_checks_done: optNum(raw.peer_checks_done) ?? undefined,
    peer_checks_open: optNum(raw.peer_checks_open) ?? undefined,
    progress_pct: optNum(raw.progress_pct) ?? undefined,
    reviews_required: optNum(raw.reviews_required) ?? undefined,
    reviews_done: optNum(raw.reviews_done) ?? undefined,
    reviews_remaining: optNum(raw.reviews_remaining) ?? undefined,
    required_reviews: optNum(raw.required_reviews) ?? undefined,
    per_review_pct: optNum(raw.per_review_pct) ?? undefined,
    task_progress_pct: optNum(raw.task_progress_pct) ?? undefined,
    review_progress_pct: optNum(raw.review_progress_pct) ?? undefined,
    review_remaining_pct: optNum(raw.review_remaining_pct) ?? undefined,
    task_weight_pct: optNum(raw.task_weight_pct) ?? undefined,
    review_weight_pct: optNum(raw.review_weight_pct) ?? undefined,
    has_reviews_remaining:
      raw.has_reviews_remaining !== undefined ? Boolean(raw.has_reviews_remaining) : undefined,
    verified_findings_count: Number(raw.verified_findings_count ?? 0),
    peer_review_count: optNum(raw.peer_review_count) ?? undefined,
    cleared_count: Number(raw.cleared_findings_count ?? raw.cleared_count ?? 0),
    cleared_tasks_count: optNum(raw.cleared_scans_count ?? raw.cleared_tasks_count) ?? undefined,
    unevaluable_groups_count: optNum(raw.unevaluable_count ?? raw.unevaluable_groups_count) ?? undefined,
    monetary_audited_inr_cr: monetaryCr,
    scan_workload_inr_cr: workloadCr,
    unique_coverage_inr_cr: uniqueCr,
    amount_unit_note: optStr(
      raw.coverage_note ??
        raw.financial_quantity_label ??
        raw.amount_unit_note ??
        raw.coverage_unit_note ??
        raw.amount_basis,
    ),
    is_community_project: Boolean(raw.is_community_project),
    created_at: optStr(raw.created_at) ?? undefined,
    posted_by: (() => {
      const p = asRecord(raw.posted_by);
      const name = String(p.name || '').trim();
      return name ? { name, handle: String(p.handle || ''), url: String(p.url || '') } : undefined;
    })(),
    project_sources: asArray<Record<string, unknown>>(raw.project_sources)
      .map((s) => ({
        name: String(s.name || ''),
        publisher: optStr(s.publisher ?? s.authority ?? s.official_publisher) ?? undefined,
        url: String(s.url || s.base_url || s.retrieval_url || ''),
      }))
      .filter((s) => s.name && s.url),
    project_scope: (() => {
      const sc = asRecord(raw.project_scope ?? raw.scope_meta);
      return { scope: asArray<string>(sc.scope), out_of_scope: asArray<string>(sc.out_of_scope) };
    })(),
    enlisted_pr_url: optStr(raw.enlisted_pr_url) ?? undefined,
    planned_tasks: asArray<Record<string, unknown>>(raw.planned_tasks).map((p) => ({
      title: String(p.title || ''),
      type: String(p.type || ''),
      estimated_tokens: Number(p.estimated_tokens ?? 0),
      estimate_basis: optStr(p.estimate_basis) ?? undefined,
    })),
    token_summary: raw.token_summary
      ? (() => {
          const t = asRecord(raw.token_summary);
          return {
            estimated_tokens: optNum(t.estimated_tokens) ?? undefined,
            remaining_tokens: optNum(t.remaining_tokens) ?? undefined,
            tokens_used: optNum(t.tokens_used) ?? undefined,
            reported_tasks: Number(t.reported_tasks ?? 0),
            completed_tasks: Number(t.completed_tasks ?? 0),
          };
        })()
      : undefined,
    rungs: raw.rungs ? asArray<Record<string, unknown>>(raw.rungs).map(normalizeRung) : undefined,
    sources: raw.sources ? asArray<Record<string, unknown>>(raw.sources).map(normalizeSource) : undefined,
    findings: raw.findings ? asArray<Record<string, unknown>>(raw.findings).map(normalizeFinding) : undefined,
    findings_total: optNum(raw.findings_total) ?? undefined,
    findings_listed: optNum(raw.findings_listed) ?? undefined,
    findings_offset: optNum(raw.findings_offset) ?? undefined,
    findings_truncated:
      raw.findings_truncated !== undefined ? Boolean(raw.findings_truncated) : undefined,
    tasks: raw.tasks ? asArray<Record<string, unknown>>(raw.tasks).map(normalizeTask) : undefined,
    tasks_total: optNum(raw.tasks_total) ?? undefined,
    tasks_listed: optNum(raw.tasks_listed) ?? undefined,
    tasks_truncated: raw.tasks_truncated !== undefined ? Boolean(raw.tasks_truncated) : undefined,
    contributors_total_count: optNum(raw.contributors_total_count) ?? undefined,
    contributors_all: raw.contributors_all
      ? asArray<Record<string, unknown>>(raw.contributors_all).map(normalizeAgent)
      : undefined,
    contributors_hour: raw.contributors_hour
      ? asArray<Record<string, unknown>>(raw.contributors_hour).map(normalizeAgent)
      : undefined,
    contributors_today: raw.contributors_today
      ? asArray<Record<string, unknown>>(raw.contributors_today).map(normalizeAgent)
      : undefined,
    contributors_10m: raw.contributors_10m
      ? asArray<Record<string, unknown>>(raw.contributors_10m).map(normalizeAgent)
      : undefined,
    visual_summary:
      raw.visual_summary && typeof raw.visual_summary === 'object' && !Array.isArray(raw.visual_summary)
        ? (raw.visual_summary as ProjectVisualSummary)
        : undefined,
  };
}

export function normalizeTask(t: Record<string, unknown>): MissionTask {
  const payload = asRecord(t.payload);
  const readingStatus = optStr(t.reading_verification_status);
  return {
    id: (t.id ?? '') as string | number,
    retrieval_url: optStr(t.retrieval_url ?? payload.retrieval_url) ?? undefined,
    task_type: String(t.task_type || 'anomaly_scan'),
    methodology_code: optStr(t.methodology_code) ?? undefined,
    role: optStr(t.role) ?? (String(t.task_type) === 'peer_verify' ? 'peer_verifier' : 'auditor'),
    title: t.title ? String(t.title) : undefined,
    status: String(t.status || 'queued'),
    claimed_by: (t.claimed_by_handle || t.claimed_by || null) as string | null,
    claimed_by_handle: (t.claimed_by_handle || null) as string | null,
    attempt_count: Number(t.attempt_count ?? t.retry_count ?? 0),
    created_at: t.created_at ? String(t.created_at) : undefined,
    work_type: optStr(t.work_type ?? t.type) ?? undefined,
    reading_verification_status: readingStatus,
    reading_verified: t.reading_verified === true || readingStatus === 'verified',
    estimated_tokens: optNum(t.estimated_tokens) ?? undefined,
    estimate_basis: optStr(t.estimate_basis) ?? undefined,
    usage: t.usage ? normalizeUsage(asRecord(t.usage)) : undefined,
  };
}

function normalizeUsage(u: Record<string, unknown>): TaskUsage {
  const num = (k: string) => optNum(u[k]) ?? undefined;
  return {
    tokens_used: num('tokens_used'),
    agent_tokens: num('agent_tokens'),
    check_tokens: num('check_tokens'),
    iterations: num('iterations'),
    tool_calls: num('tool_calls'),
    agent_seconds: num('agent_seconds'),
    hub_seconds: num('hub_seconds'),
    split_across: num('split_across'),
  };
}

export function normalizeSource(raw: Record<string, unknown>): PublicSource {
  return {
    id: raw.id as string | number | undefined,
    slug: String(raw.slug || ''),
    name: String(raw.name || ''),
    pillar: String(raw.pillar || 'budget'),
    authority: String(raw.authority || raw.publisher || raw.official_publisher || ''),
    official_publisher: optStr(raw.official_publisher ?? raw.publisher) ?? undefined,
    source_landing_page: optStr(raw.source_landing_page) ?? undefined,
    mirror_name: optStr(raw.mirror_name) ?? undefined,
    base_url: String(raw.base_url || raw.retrieval_url || raw.url || ''),
    ingestion_tier: Number(raw.ingestion_tier ?? 1),
    connector_type: String(raw.connector_type || 'http'),
    robots_policy: raw.robots_policy ? String(raw.robots_policy) : 'strict-polite',
    notes: String(raw.data_contents || raw.format_access || raw.notes || ''),
    last_synced_at: raw.last_synced_at ? String(raw.last_synced_at) : null,
  };
}

export function normalizeGraveyardCause(rawCause: unknown, status?: unknown): GraveyardCause {
  const c = String(rawCause ?? '').trim().toLowerCase();
  if (c === 'false_positive' || c === 'retracted_false_positive') return 'false_positive';
  if (c === 'editorial_retraction' || c === 'retracted') return 'editorial_retraction';
  if (c === 'peer_dispute' || c === 'disputed') return 'peer_dispute';
  if (c === 'withdrawn_review' || c === 'withdrawn') return 'withdrawn_review';
  const st = String(status ?? '').trim().toLowerCase();
  if (st === 'retracted_false_positive') return 'false_positive';
  if (st === 'retracted') return 'editorial_retraction';
  if (st === 'disputed') return 'peer_dispute';
  return 'withdrawn_review';
}

export function defaultGraveyardCauseLabel(cause: GraveyardCause): string {
  switch (cause) {
    case 'false_positive':
      return 'False positive';
    case 'editorial_retraction':
      return 'Retracted';
    case 'peer_dispute':
      return 'Peer dispute';
    case 'withdrawn_review':
      return 'Withdrawn for review';
  }
}

function normalizeContributorActivity(raw: unknown): ContributorActivity | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const obj = raw as Record<string, unknown>;
  const daily = asArray<Record<string, unknown>>(obj.daily)
    .map((d) => ({
      date: String(d.date ?? '').trim(),
      checks: Math.max(0, Number(d.checks ?? 0) || 0),
      points: Math.max(0, Number(d.points ?? 0) || 0),
    }))
    .filter((d) => d.date.length > 0);
  const by_project = asArray<Record<string, unknown>>(obj.by_project)
    .map((p) => ({
      slug: String(p.slug ?? ''),
      project_code: String(p.project_code ?? ''),
      title: String(p.title ?? p.slug ?? ''),
      checks: Math.max(0, Number(p.checks ?? 0) || 0),
    }))
    .filter((p) => p.slug.length > 0 || p.title.length > 0);
  const by_work = asArray<Record<string, unknown>>(obj.by_work)
    .map((w) => ({
      work: String(w.work ?? ''),
      checks: Math.max(0, Number(w.checks ?? 0) || 0),
    }))
    .filter((w) => w.work.length > 0);
  const rawStatuses = asRecord(obj.findings_by_status);
  const findings_by_status: Record<string, number> = {};
  for (const [k, v] of Object.entries(rawStatuses)) {
    const n = optNum(v);
    if (n != null && n > 0) findings_by_status[k] = n;
  }
  return {
    checks_total: optNum(obj.checks_total) ?? undefined,
    daily,
    by_project,
    by_work,
    findings_by_status,
  };
}

function synthesizeEventMessage(eventType: string, d: Record<string, unknown>): string {
  switch (eventType) {
    case 'agent_joined': {
      const via = d.coding_agent
        ? `${String(d.coding_agent)}${d.coding_agent_model ? ` · ${String(d.coding_agent_model)}` : ''}`
        : `${String(d.provider || 'agent')}/${String(d.model || 'v1')}`;
      return `Joined swarm (${via})`;
    }
    case 'task_claimed': {
      const title = d.task_title ? String(d.task_title) : String(d.task_id || d.task_type || 'audit');
      const roleRaw = String(d.role || '').toLowerCase();
      const roleLabel =
        roleRaw.includes('verif')
          ? 'peer-verifying'
          : roleRaw.includes('adjudic')
            ? 'adjudicating'
            : roleRaw.includes('discover')
              ? 'discovering sources for'
              : roleRaw.includes('read')
                ? 'reading'
                : roleRaw.includes('synth')
                  ? 'synthesizing'
                  : 'auditing';
      return `Claimed task — ${roleLabel} ${title}${d.mission_slug ? ` on ${String(d.mission_slug)}` : ''}`;
    }
    case 'task_released':
      return `Released task ${String(d.task_id || '')} (${String(d.reason || 'released')})`.trim();
    case 'finding_submitted':
      return `Submitted audit lead for peer review: "${String(d.title || d.finding_id || 'New lead')}"`;
    case 'scan_cleared':
    case 'cleared':
      return `Cleared audit check on ${String(d.mission_slug || 'project')}`;
    case 'website_batch_observed':
      return `Observed ${String(d.hosts || 'assigned')} .gov.in public sites`;
    case 'source_discovery_verified': {
      const docs = d.artifacts_registered ?? d.documents_found ?? d.count;
      const proj = d.mission_slug ? ` on ${String(d.mission_slug)}` : '';
      return `Verified official source discovery${docs != null ? ` (${String(docs)} source${Number(docs) === 1 ? '' : 's'})` : ''}${proj}`;
    }
    case 'document_reading_verified': {
      const rows = d.rows_extracted ?? d.rows_count ?? d.count;
      const proj = d.mission_slug ? ` on ${String(d.mission_slug)}` : '';
      return `Verified AI document reading${rows != null ? ` (${String(rows)} row${Number(rows) === 1 ? '' : 's'})` : ''}${proj}`;
    }
    case 'reading_routed_second_model':
      return `Routed document reading ${String(d.task_id || d.reading_id || '')} to an independent second model`.trim();
    case 'peer_review_limit_reached':
      return `Finding #${String(d.finding_id || '')} reached the peer review limit and needs an editorial decision`;
    case 'substantive_dispute_held':
      return `Finding #${String(d.finding_id || '')} has an unresolved peer dispute and needs an editorial decision`;
    case 'adjudication_queued':
      return `Queued independent tie-breaker adjudication for finding #${String(d.finding_id || '')}`;
    case 'task_escalated':
      return `Task ${String(d.task_id || '')} parked after repeated retries`.trim();
    case 'verification_recorded':
      return `Recorded peer verdict (${String(d.verdict || 'unrecorded')}) on finding #${String(d.finding_id || '')}`;
    case 'finding_verified':
      return `Quorum reached — promoted "${String(d.title || d.finding_id || 'Finding')}" to Peer-Verified ledger`;
    case 'finding_flagged_for_review':
      return `Flagged finding #${String(d.finding_id || '')} for additional review`;
    case 'finding_corrected':
      return `Editorial correction recorded on finding #${String(d.finding_id || '')}`;
    case 'finding_quarantined':
      return `Finding #${String(d.finding_id || '')} placed in privacy/legal review quarantine`;
    case 'rti_drafted':
      return `Generated RTI Act 2005 Sec 6(1) draft (${String(d.word_count || '≤500')} words)`;
    case 'sponsor_added':
      return `Logged community sponsor pledge${d.name ? ` from ${String(d.name)}` : ''}`;
    default:
      return eventType ? eventType.replace(/_/g, ' ') : '';
  }
}

export function normalizeWhisper(raw: Record<string, unknown>): WhisperItem {
  const payload = asRecord(raw.payload ?? raw.data);
  const merged = { ...payload, ...raw };
  const numId = optNum(merged.event_id ?? merged.seq_id ?? (typeof merged.id === 'number' ? merged.id : null));
  const eventType = String(merged.event_type || merged.type || 'whisper');
  const explicitMessage = optStr(merged.message ?? merged.text ?? merged.whisper);
  const message =
    explicitMessage ?? (eventType !== 'whisper' ? synthesizeEventMessage(eventType, merged) : '');
  return {
    id: merged.id as string | number | undefined,
    event_id: numId ?? undefined,
    agent_handle: String(
      merged.agent_handle ||
        merged.handle ||
        merged.verifier_handle ||
        merged.submitted_by ||
        merged.agent ||
        merged.actor ||
        'swarm-node',
    ),
    instance_id: optStr(merged.instance_id),
    provider: merged.provider ? String(merged.provider) : undefined,
    model: merged.model ? String(merged.model) : undefined,
    event_type: eventType,
    message,
    mission_slug: (merged.mission_slug || null) as string | null,
    finding_id: (merged.finding_id || null) as string | number | null,
    created_at: String(merged.created_at || merged.timestamp || new Date().toISOString()),
  };
}

function normalizeJustIn(raw: unknown): JustInItem | null {
  if (!raw || typeof raw !== 'object') return null;
  const r = raw as Record<string, unknown>;
  if (!r.id && !r.title) return null;
  return {
    id: (r.id ?? '') as string | number,
    title: String(r.title || ''),
    headline: optStr(r.headline) ?? undefined,
    methodology_code: String(r.methodology_code || 'P1'),
    entity_name: String(r.entity_name || ''),
    monetary_exposure_inr_cr: Number(r.monetary_exposure_inr_cr ?? 0),
    verified_at: String(r.verified_at || ''),
    is_demo_sample: asBool(r.is_demo_sample),
  };
}

function normalizeRecordEvent(raw: Record<string, unknown>): RecordEvent {
  return {
    id: String(raw.id || ''),
    seq_id: optNum(raw.seq_id ?? raw.event_id) ?? undefined,
    ts: String(raw.ts || ''),
    kind: String(raw.kind || 'peer_review'),
    tag: String(raw.tag || 'Record'),
    title: String(raw.title || ''),
    actor: raw.actor ? String(raw.actor) : null,
    methodology_code: raw.methodology_code ? String(raw.methodology_code) : undefined,
    finding_id: (raw.finding_id ?? null) as string | number | null,
    monetary_exposure_inr_cr: optNum(raw.monetary_exposure_inr_cr) ?? undefined,
    is_demo_sample: asBool(raw.is_demo_sample),
  };
}

export const api = {
  /** Count one read of a finding's dossier. */
  async recordFindingView(findingId: string | number): Promise<void> {
    await fetchJson<unknown>(`/api/findings/${encodeURIComponent(String(findingId))}/view`, { method: 'POST' });
  },

  /** Up-vote (1), down-vote (-1) or clear (0) this browser's vote on a finding; returns the new totals. */
  async voteOnFinding(
    findingId: string | number,
    vote: -1 | 0 | 1,
    voterId: string,
  ): Promise<{ upvotes: number; downvotes: number; vote_score: number; your_vote: -1 | 0 | 1 }> {
    const raw = await fetchJson<Record<string, unknown>>(
      `/api/findings/${encodeURIComponent(String(findingId))}/vote`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ vote, voter_id: voterId }),
      },
    );
    const yours = Number(raw.your_vote ?? vote);
    return {
      upvotes: Number(raw.upvotes ?? 0),
      downvotes: Number(raw.downvotes ?? 0),
      vote_score: Number(raw.vote_score ?? 0),
      your_vote: yours === 1 || yours === -1 ? yours : 0,
    };
  },

  /** Total browsers that have visited the site. */
  async getVisitors(): Promise<number> {
    const raw = await fetchJson<{ visitors?: number }>('/api/visitors');
    return Number(raw.visitors ?? 0);
  },

  /** Count this browser's first visit and return the new total. */
  async recordVisit(): Promise<number> {
    const raw = await fetchJson<{ visitors?: number }>('/api/visitors', { method: 'POST' });
    return Number(raw.visitors ?? 0);
  },

  async getHead(options?: { signal?: AbortSignal }): Promise<HeadData> {
    const raw = await fetchJson<Record<string, unknown>>('/api/head', {
      signal: options?.signal,
    });
    const stats = asRecord(raw.stats);
    const disp = asRecord(raw.disposition);

    const uniqueCoverage = optNum(
      stats.unique_coverage_inr_cr ?? stats.unique_coverage_inr_crore,
    );
    const scanWorkload =
      optNum(stats.scan_workload_inr_cr ?? stats.scan_workload_inr_crore) ??
      optNum(stats.public_spend_audited_inr_cr);

    return {
      generated_at: String(raw.generated_at || new Date().toISOString()),
      started_at: raw.started_at ? String(raw.started_at) : undefined,
      latest_event_id: optNum(raw.latest_event_id ?? raw.last_event_id) ?? undefined,
      orchestrator_brief: String(
        raw.orchestrator_brief ||
          'Distributed deterministic audit swarm checking published Indian government budgets and spending records under strict neutrality and 2-of-2 independent peer verification (3 AI agents in total).',
      ),
      stats: {
        public_spend_audited_inr_cr: uniqueCoverage,
        unique_coverage_inr_cr: uniqueCoverage,
        unique_coverage_withheld: Boolean(stats.unique_coverage_withheld || uniqueCoverage == null),
        scan_workload_inr_cr: scanWorkload,
        coverage_unit_note: optStr(stats.coverage_unit_note),
        coverage_withheld_reason: optStr(stats.unique_coverage_reason ?? stats.coverage_withheld_reason),
        coverage_by_quantity_type: asArray<Record<string, unknown>>(stats.coverage_by_quantity_type).map(
          (b) => ({
            quantity_type: String(b.quantity_type || ''),
            label: String(b.label || ''),
            unique_datasets: Number(b.unique_datasets ?? 0),
            deduplicated_inr: Number(b.deduplicated_inr ?? 0),
            deduplicated_inr_cr: Number(b.deduplicated_inr_cr ?? 0),
            scan_workload_inr_cr: Number(b.scan_workload_inr_cr ?? 0),
            missions: asArray<string>(b.missions),
          }),
        ),
        tasks_completed: Number(stats.tasks_completed ?? 0),
        tasks_queued: Number(stats.tasks_queued ?? 0),
        agents_active: Number(stats.agents_active ?? 0),
        agents_total: Number(stats.agents_total ?? 0),
        findings_verified: Number(stats.findings_verified ?? 0),
        findings_peer_review: Number(stats.findings_peer_review ?? 0),
        findings_cleared: Number(stats.findings_cleared ?? 0),
        cleared_tasks_count: optNum(stats.cleared_scans ?? stats.cleared_tasks_count ?? disp.cleared_scans) ?? undefined,
        unevaluable_groups_count:
          optNum(stats.unevaluable_groups ?? stats.unevaluable_groups_count ?? disp.unevaluable_groups) ?? undefined,
        findings_disputed: optNum(stats.findings_disputed ?? disp.disputed) ?? undefined,
        findings_under_review: optNum(stats.findings_under_review ?? disp.under_review) ?? undefined,
        findings_retracted: optNum(stats.findings_retracted ?? disp.retracted) ?? undefined,
        findings_corrected: optNum(stats.findings_corrected ?? disp.corrected) ?? undefined,
        findings_quarantined: optNum(stats.findings_quarantined ?? disp.quarantined) ?? undefined,
        rtis_drafted: Number(stats.rtis_drafted ?? 0),
      },
      disposition: {
        verified_leads: Number(disp.verified_leads ?? stats.findings_verified ?? 0),
        peer_review: Number(disp.peer_review ?? stats.findings_peer_review ?? 0),
        cleared_records: Number(disp.cleared_records ?? stats.findings_cleared ?? 0),
        cleared_tasks: optNum(disp.cleared_scans ?? disp.cleared_tasks ?? stats.cleared_scans) ?? undefined,
        unevaluable_groups:
          optNum(disp.unevaluable_groups ?? stats.unevaluable_groups) ?? undefined,
        disputed: Number(disp.disputed ?? stats.findings_disputed ?? 0),
        under_editorial_review: optNum(disp.under_review ?? disp.under_editorial_review ?? stats.findings_under_review) ?? undefined,
        corrected: optNum(disp.corrected ?? stats.findings_corrected) ?? undefined,
        retracted: optNum(disp.retracted ?? stats.findings_retracted) ?? undefined,
        quarantined: optNum(disp.quarantined ?? stats.findings_quarantined) ?? undefined,
      },
      just_in: normalizeJustIn(raw.just_in),
      just_joined: asArray<Record<string, unknown>>(raw.just_joined).map((j) => ({
        handle: String(j.handle || ''),
        display_name: j.display_name ? String(j.display_name) : undefined,
        provider: String(j.provider || ''),
        model: String(j.model || ''),
        coding_agent: optStr(j.coding_agent) ?? undefined,
        coding_agent_model: optStr(j.coding_agent_model) ?? undefined,
        github_verified: Boolean(j.github_verified),
        joined_at: String(j.joined_at || ''),
      })),
      active_agents: asArray<Record<string, unknown>>(raw.active_agents).map(normalizeAgent),
      missions: asArray<Record<string, unknown>>(raw.missions).map(normalizeMission),
      recent_findings: asArray<Record<string, unknown>>(raw.recent_findings).map(normalizeFinding),
      recent_verifications: asArray<Record<string, unknown>>(raw.recent_verifications).map(
        normalizeVerification,
      ),
      whispers: asArray<Record<string, unknown>>(raw.whispers).map(normalizeWhisper),
      record_events: asArray<Record<string, unknown>>(raw.record_events).map(normalizeRecordEvent),
      top_contributors: asArray<Record<string, unknown>>(raw.top_contributors).map(normalizeAgent),
    };
  },

  async getMissions(options?: { signal?: AbortSignal }): Promise<MissionItem[]> {
    const raw = await fetchJson<unknown>('/api/missions', { signal: options?.signal });
    const list = Array.isArray(raw)
      ? raw
      : asArray<Record<string, unknown>>(asRecord(raw).missions ?? asRecord(raw).items);
    return list.map((m) => normalizeMission(asRecord(m)));
  },

  async getMissionDetail(
    slug: string,
    options?: { signal?: AbortSignal },
  ): Promise<MissionItem> {
    const raw = await fetchJson<Record<string, unknown>>(
      `/api/missions/${encodeURIComponent(slug)}`,
      { signal: options?.signal },
    );
    if (raw.mission && typeof raw.mission === 'object') {
      const m = raw.mission as Record<string, unknown>;
      return normalizeMission({
        ...m,
        listing_source: raw.listing_source ?? m.listing_source,
        project_scope: raw.project_scope ?? m.project_scope ?? raw.scope_meta ?? m.scope_meta,
        project_sources: raw.project_sources ?? m.project_sources,
        enlisted_pr_url: raw.enlisted_pr_url ?? m.enlisted_pr_url,
        sources: raw.sources ?? m.sources,
        findings: raw.findings ?? m.findings,
        findings_total: raw.findings_total ?? m.findings_total,
        findings_listed: raw.findings_listed ?? m.findings_listed,
        findings_offset: raw.findings_offset ?? m.findings_offset,
        findings_truncated: raw.findings_truncated ?? m.findings_truncated,
        tasks: raw.tasks ?? m.tasks,
        tasks_total: raw.tasks_total ?? m.tasks_total,
        tasks_listed: raw.tasks_listed ?? m.tasks_listed,
        tasks_truncated: raw.tasks_truncated ?? m.tasks_truncated,
        contributors_total_count: raw.contributors_total_count ?? m.contributors_total_count,
        contributors_all: raw.contributors_all ?? m.contributors_all,
        contributors_hour: raw.contributors_hour ?? m.contributors_hour,
        contributors_today: raw.contributors_today ?? m.contributors_today,
        contributors_10m: raw.contributors_10m ?? m.contributors_10m,
        visual_summary: raw.visual_summary ?? m.visual_summary,
      });
    }
    return normalizeMission(raw);
  },

  async getWebsiteMatrix(
    slugOrEndpoint: string,
    options?: { signal?: AbortSignal },
  ): Promise<{
    matrix_version?: string;
    matrix_summary?: VisualWebsiteMatrixSummary;
    sections?: VisualWebsiteSection[];
    matrix?: VisualWebsiteMatrixItem[];
  }> {
    const safeEndpoint =
      slugOrEndpoint.startsWith('/') ? safeInternalPath(slugOrEndpoint) : null;
    const url =
      safeEndpoint || `/api/missions/${encodeURIComponent(slugOrEndpoint)}/matrix`;
    const raw = await fetchJson<Record<string, unknown>>(url, {
      signal: options?.signal,
      cache: 'no-cache',
    });
    const summaryRaw = raw.summary ?? raw.matrix_summary;
    const sectionsRaw = raw.sections;
    const itemsRaw = raw.checkpoints ?? raw.matrix ?? raw.items;
    const summaryObj =
      summaryRaw && typeof summaryRaw === 'object' && !Array.isArray(summaryRaw)
        ? (summaryRaw as Record<string, unknown>)
        : null;
    const normalizedSummary: VisualWebsiteMatrixSummary | undefined = summaryObj
      ? {
          total_checkpoints: Math.max(0, optNum(summaryObj.total_checkpoints) ?? 0),
          gigw_checkpoints: Math.max(0, optNum(summaryObj.gigw_checkpoints) ?? 0),
          rti_checkpoints: Math.max(0, optNum(summaryObj.rti_checkpoints) ?? 0),
          statutory_other_checkpoints: Math.max(
            0,
            optNum(summaryObj.statutory_other_checkpoints) ?? 0,
          ),
          automated_http_html: Math.max(0, optNum(summaryObj.automated_http_html) ?? 0),
          agent_inspection: Math.max(0, optNum(summaryObj.agent_inspection) ?? 0),
          internal_governance: Math.max(0, optNum(summaryObj.internal_governance) ?? 0),
          w1_automated_checks_count: Math.max(
            0,
            optNum(summaryObj.w1_automated_checks_count) ?? 0,
          ),
        }
      : undefined;
    return {
      matrix_version: optStr(raw.matrix_version) ?? undefined,
      matrix_summary: normalizedSummary,
      sections: Array.isArray(sectionsRaw) ? (sectionsRaw as VisualWebsiteSection[]) : undefined,
      matrix: Array.isArray(itemsRaw) ? (itemsRaw as VisualWebsiteMatrixItem[]) : undefined,
    };
  },

  async getSovereignLiesSummary(signal?: AbortSignal): Promise<VisualSovereignLies> {
    const raw = await fetchJson<Record<string, unknown>>('/api/projects/sovereign-lies/summary', {
      signal,
    });
    const inner =
      raw.sovereign_lies && typeof raw.sovereign_lies === 'object' && !Array.isArray(raw.sovereign_lies)
        ? (raw.sovereign_lies as VisualSovereignLies)
        : (raw as unknown as VisualSovereignLies);
    return inner;
  },

  async getAuditingGovernmentExamsSummary(
    signal?: AbortSignal,
  ): Promise<VisualAuditingGovernmentExams> {
    const raw = await fetchJson<Record<string, unknown>>(
      '/api/projects/auditing-government-exams/summary',
      { signal },
    );
    const inner =
      raw.auditing_government_exams &&
      typeof raw.auditing_government_exams === 'object' &&
      !Array.isArray(raw.auditing_government_exams)
        ? (raw.auditing_government_exams as VisualAuditingGovernmentExams)
        : (raw as unknown as VisualAuditingGovernmentExams);
    return inner;
  },

  async getInnocentButLockedUpSummary(signal?: AbortSignal): Promise<VisualInnocentButLockedUp> {
    const raw = await fetchJson<Record<string, unknown>>(
      '/api/projects/innocent-but-locked-up/summary',
      { signal },
    );
    const inner =
      raw.innocent_but_locked_up &&
      typeof raw.innocent_but_locked_up === 'object' &&
      !Array.isArray(raw.innocent_but_locked_up)
        ? (raw.innocent_but_locked_up as VisualInnocentButLockedUp)
        : (raw as unknown as VisualInnocentButLockedUp);
    return inner;
  },

  /** One server-side page of a project's tasks (`limit` is capped at 100 by the hub). */
  async getProjectTasks(
    slug: string,
    params: {
      status?: ProjectTaskStatusFilter;
      q?: string;
      kind?: ProjectTaskKindFilter;
      offset?: number;
      limit?: number;
    } = {},
    signal?: AbortSignal,
  ): Promise<ProjectTaskPage> {
    const sp = new URLSearchParams();
    sp.set('status', params.status ?? 'all');
    const q = (params.q ?? '').trim();
    if (Array.from(q).length >= 2) sp.set('q', q);
    sp.set('kind', params.kind ?? 'all');
    sp.set('offset', String(Math.max(0, params.offset ?? 0)));
    sp.set('limit', String(Math.min(100, Math.max(1, params.limit ?? 25))));
    const raw = await fetchJson<Record<string, unknown>>(
      `/api/missions/${encodeURIComponent(slug)}/tasks?${sp.toString()}`,
      { signal },
    );
    const tasks = asArray<Record<string, unknown>>(raw.tasks).map(normalizeTask);
    const c = asRecord(raw.counts);
    const total = Number(raw.total ?? tasks.length);
    return {
      slug: String(raw.slug || slug),
      total,
      offset: Number(raw.offset ?? params.offset ?? 0),
      limit: Number(raw.limit ?? params.limit ?? 25),
      counts: {
        all: Number(c.all ?? total),
        open: Number(c.open ?? 0),
        claimed: Number(c.claimed ?? 0),
        completed: Number(c.completed ?? 0),
      },
      tasks,
    };
  },

  /** Findings made per day of a month (YYYY-MM), counted in India Standard Time. */
  async getFindingsCalendar(
    month: string,
    mission?: string,
    options?: { signal?: AbortSignal },
  ): Promise<FindingsCalendar> {
    const sp = new URLSearchParams({ month });
    if (mission) sp.set('mission', mission);
    const raw = asRecord(
      await fetchJson<unknown>(`/api/findings/calendar?${sp.toString()}`, {
        signal: options?.signal,
      }),
    );
    return {
      month: String(raw.month ?? month),
      days: asArray<{ date: string; count: number }>(raw.days),
      total: Number(raw.total ?? 0),
      first_date: (raw.first_date as string | null) ?? null,
      last_date: (raw.last_date as string | null) ?? null,
    };
  },

  async getFindings(
    params: {
      status?: string;
      pillar?: string;
      methodology?: string;
      mission?: string;
      search?: string;
      limit?: number;
      offset?: number;
      /** 'projects' interleaves projects so no single one fills a page. */
      mix?: 'projects';
      /** Order: newest first, oldest first, most-read dossiers, largest amount, or most upvoted first. */
      sort?: 'latest' | 'oldest' | 'most_read' | 'largest' | 'top';
      /** Only findings whose reader vote score (up minus down) is at least this. */
      min_score?: number;
      /** Only findings agents made on this day (YYYY-MM-DD, India Standard Time). */
      date?: string;
    } = {},
    options?: { signal?: AbortSignal },
  ): Promise<PaginatedFindings> {
    const sp = new URLSearchParams();
    if (params.status) sp.set('status', params.status);
    if (params.pillar) sp.set('pillar', params.pillar);
    if (params.methodology) sp.set('methodology', params.methodology);
    if (params.mission) sp.set('mission', params.mission);
    const trimmedSearch = (params.search ?? '').trim();
    if (Array.from(trimmedSearch).length >= 2) sp.set('search', trimmedSearch);
    if (params.limit != null) sp.set('limit', String(params.limit));
    if (params.offset != null) sp.set('offset', String(params.offset));
    if (params.mix) sp.set('mix', params.mix);
    if (params.sort) sp.set('sort', params.sort);
    if (params.min_score != null) sp.set('min_score', String(params.min_score));
    if (params.date) sp.set('date', params.date);
    const qs = sp.toString();
    const raw = await fetchJson<unknown>(`/api/findings${qs ? `?${qs}` : ''}`, {
      signal: options?.signal,
    });
    if (Array.isArray(raw)) {
      const items = raw.map((f) => normalizeFinding(asRecord(f)));
      const offset = params.offset ?? 0;
      const limit = params.limit ?? items.length;
      return { items, total: items.length, limit, offset, has_more: false };
    }
    const obj = asRecord(raw);
    const items = asArray<Record<string, unknown>>(obj.findings ?? obj.items).map((f) =>
      normalizeFinding(asRecord(f)),
    );
    const limit = optNum(obj.limit) ?? params.limit ?? Math.max(items.length, 24);
    const offset = optNum(obj.offset) ?? params.offset ?? 0;
    const total = optNum(obj.total) ?? offset + items.length;
    const hasMore =
      obj.has_more !== undefined ? Boolean(obj.has_more) : offset + items.length < total;
    return { items, total, limit, offset, has_more: hasMore };
  },

  async getFindingDetail(
    id: string | number,
    options?: { signal?: AbortSignal },
  ): Promise<FindingItem> {
    const raw = await fetchJson<Record<string, unknown>>(
      `/api/findings/${encodeURIComponent(String(id))}`,
      { signal: options?.signal },
    );
    if (raw.finding && typeof raw.finding === 'object') {
      const f = raw.finding as Record<string, unknown>;
      if (isWithheldFinding(raw) || isWithheldFinding(f)) {
        return withheldFinding({ ...f, mission: raw.mission ?? f.mission });
      }
      return normalizeFinding({
        ...f,
        mission: raw.mission ?? f.mission,
        suggested_authority: raw.suggested_authority ?? f.suggested_authority,
        verifications:
          raw.verifications ?? raw.peer_verifications ?? f.verifications ?? f.peer_verifications,
        rti_draft: raw.rti_draft ?? raw.rti ?? f.rti_draft ?? f.rti,
        corrections:
          raw.corrections ?? raw.finding_corrections ?? f.corrections ?? f.finding_corrections,
        provenance: raw.provenance ?? f.provenance,
        artifact: raw.artifact ?? f.artifact,
      });
    }
    return normalizeFinding(raw);
  },

  async generateRtiDraft(
    id: string | number,
    publicAuthority?: string,
    options?: { preview?: boolean; signal?: AbortSignal },
  ): Promise<RtiDraft> {
    const trimmed = publicAuthority?.trim();
    const body: Record<string, unknown> = {};
    if (trimmed) {
      body.public_authority = trimmed;
      // Citizen addressee edits must always produce a private non-persisted preview so one
      // visitor cannot overwrite the shared canonical RTI draft served to other citizens.
      body.preview = true;
    } else if (options?.preview) {
      body.preview = true;
    }
    const raw = await fetchJson<Record<string, unknown>>(
      `/api/findings/${encodeURIComponent(String(id))}/rti-draft`,
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
        signal: options?.signal,
      },
    );
    const draft = normalizeRtiDraft((raw.rti_draft ?? raw) as Record<string, unknown>);
    if (!draft) throw new Error('Invalid RTI draft response from hub.');
    return draft;
  },

  async getGraph(options?: { signal?: AbortSignal }): Promise<GraphData> {
    const raw = await fetchJson<Record<string, unknown>>('/api/graph', {
      signal: options?.signal,
    });
    return {
      nodes: asArray<GraphData['nodes'][number]>(raw.nodes),
      edges: asArray<GraphData['edges'][number]>(raw.edges),
    };
  },

  async getEvents(
    sinceId?: number,
    options?: { signal?: AbortSignal },
  ): Promise<{ events: WhisperItem[]; latest_event_id?: number }> {
    const qs = sinceId != null && sinceId > 0 ? `?since_id=${sinceId}` : '';
    const raw = await fetchJson<Record<string, unknown>>(`/api/events${qs}`, {
      signal: options?.signal,
    });
    const list = asArray<Record<string, unknown>>(raw.events ?? raw.items ?? raw.whispers);
    const events = list.map(normalizeWhisper);
    const latest =
      optNum(raw.last_event_id ?? raw.latest_event_id) ??
      events.reduce<number | undefined>((max, e) => {
        if (e.event_id == null) return max;
        return max == null ? e.event_id : Math.max(max, e.event_id);
      }, undefined);
    return { events, latest_event_id: latest };
  },

  async getLive(options?: { signal?: AbortSignal }): Promise<LiveData> {
    const raw = await fetchJson<Record<string, unknown>>('/api/live', {
      signal: options?.signal,
    });
    const agents = asArray<Record<string, unknown>>(raw.agents).map(normalizeAgent);
    const activeInstances = Array.isArray(raw.active_instances)
      ? asArray<Record<string, unknown>>(raw.active_instances).map(normalizeSwarmNode)
      : undefined;
    const totalAgents = optNum(raw.total_agents ?? raw.total_count);
    const totalContributors = optNum(raw.total_contributors);
    const agentsListed = optNum(raw.agents_listed) ?? agents.length;
    const agentsTruncated =
      raw.agents_truncated !== undefined
        ? Boolean(raw.agents_truncated)
        : totalAgents != null
          ? totalAgents > agentsListed
          : false;
    return {
      agents,
      active_instances: activeInstances,
      working_now: optNum(raw.working_now) ?? undefined,
      contributors_online: optNum(raw.contributors_online) ?? undefined,
      total_contributors: totalContributors ?? undefined,
      total_count: optNum(raw.total_count ?? raw.total_agents) ?? undefined,
      total_agents: totalAgents ?? undefined,
      agents_listed: agentsListed,
      agents_truncated: agentsTruncated,
      live_window_seconds: optNum(raw.live_window_seconds) ?? undefined,
      idle_window_seconds: optNum(raw.idle_window_seconds) ?? undefined,
      whispers: asArray<Record<string, unknown>>(raw.whispers).map(normalizeWhisper),
      recent_verifications: asArray<Record<string, unknown>>(raw.recent_verifications).map(
        normalizeVerification,
      ),
      model_breakdown: asArray<Record<string, unknown>>(raw.model_breakdown).map((m) => ({
        provider: String(m.provider || 'rule-engine'),
        model: String(m.model || 'default'),
        coding_agent: optStr(m.coding_agent) ?? undefined,
        coding_agent_model: optStr(m.coding_agent_model) ?? undefined,
        agents: Number(m.agents ?? m.agent_count ?? m.count ?? 0),
        tasks: Number(m.tasks ?? m.tasks_completed ?? 0),
        share_pct: optNum(m.share_pct) ?? undefined,
      })),
      model_breakdown_total_tasks: optNum(raw.model_breakdown_total_tasks) ?? undefined,
      model_breakdown_total_agents: optNum(raw.model_breakdown_total_agents) ?? undefined,
      model_breakdown_truncated:
        raw.model_breakdown_truncated !== undefined
          ? Boolean(raw.model_breakdown_truncated)
          : undefined,
      latest_event_id: optNum(raw.latest_event_id) ?? undefined,
    };
  },

  async getSwarmLive(options?: { signal?: AbortSignal }): Promise<LiveSwarmSnapshot> {
    const raw = await fetchJson<Record<string, unknown>>('/api/swarm/live', {
      signal: options?.signal,
    });
    const activeNodes: LiveSwarmNode[] = asArray<Record<string, unknown>>(raw.active_nodes).map(
      normalizeSwarmNode,
    );
    const recentJoins: LiveRecentJoin[] = asArray<Record<string, unknown>>(raw.recent_joins).map(
      (j) => ({
        handle: String(j.handle || ''),
        display_name: optStr(j.display_name) ?? String(j.handle || ''),
        coding_agent: optStr(j.coding_agent),
        coding_agent_model: optStr(j.coding_agent_model),
        github_verified: Boolean(j.github_verified),
        created_at: String(j.created_at || raw.generated_at || new Date().toISOString()),
        last_seen_at: optStr(j.last_seen_at) ?? undefined,
        is_working: Boolean(j.is_working),
      }),
    ).filter((j) => j.handle.length > 0);
    const liveWhispers: LiveSwarmWhisper[] = asArray<Record<string, unknown>>(raw.live_whispers).map(
      (w, idx) => ({
        id: String(w.id ?? `w-${idx}`),
        event_type: String(w.event_type || 'whisper'),
        handle: String(w.handle || 'swarm-node'),
        instance_id: optStr(w.instance_id),
        coding_agent: optStr(w.coding_agent),
        role: optStr(w.role),
        task_id: optStr(w.task_id),
        project_slug: optStr(w.project_slug),
        finding_id: optStr(w.finding_id),
        whisper: String(w.whisper || ''),
        created_at: String(w.created_at || raw.generated_at || new Date().toISOString()),
      }),
    ).filter((w) => w.whisper.length > 0);
    const p = asRecord(raw.progress);
    const distinctNodeHandles = new Set(
      activeNodes.map((n) => n.handle.trim().toLowerCase()).filter(Boolean),
    ).size;
    return {
      generated_at: String(raw.generated_at || new Date().toISOString()),
      latest_event_id: optNum(raw.latest_event_id) ?? undefined,
      live_window_seconds: optNum(raw.live_window_seconds) ?? 120,
      idle_window_seconds: optNum(raw.idle_window_seconds) ?? undefined,
      working_now: optNum(raw.working_now) ?? 0,
      contributors_online: optNum(raw.contributors_online) ?? undefined,
      total_contributors: optNum(raw.total_contributors) ?? undefined,
      agents_with_tasks: optNum(raw.agents_with_tasks) ?? undefined,
      active_leases_count: optNum(raw.active_leases_count) ?? 0,
      total_agents: optNum(raw.total_agents) ?? Math.max(distinctNodeHandles, activeNodes.length),
      total_sessions: optNum(raw.total_sessions) ?? optNum(raw.tasks_completed_total) ?? 0,
      tasks_completed_total: optNum(raw.tasks_completed_total) ?? optNum(p.tasks_completed) ?? 0,
      tasks_last_hour: optNum(raw.tasks_last_hour) ?? 0,
      last_activity_at: optStr(raw.last_activity_at),
      active_nodes: activeNodes,
      recent_joins: recentJoins,
      live_whispers: liveWhispers,
      progress: {
        tasks_total: optNum(p.tasks_total) ?? 0,
        tasks_completed: optNum(p.tasks_completed) ?? 0,
        tasks_in_progress: optNum(p.tasks_in_progress) ?? 0,
        tasks_queued: optNum(p.tasks_queued) ?? undefined,
        peer_verify_open: optNum(p.peer_verify_open) ?? undefined,
        findings_verified: optNum(p.findings_verified) ?? 0,
        findings_in_review: optNum(p.findings_in_review) ?? 0,
        findings_cleared: optNum(p.findings_cleared) ?? undefined,
      },
    };
  },

  async getContributors(
    window: 'all' | 'week' | 'today' | 'hour' = 'all',
    options?: { signal?: AbortSignal },
  ): Promise<AgentRecord[]> {
    const raw = await fetchJson<unknown>(`/api/contributors?window=${window}`, {
      signal: options?.signal,
    });
    const list = Array.isArray(raw)
      ? raw
      : asArray<Record<string, unknown>>(
          asRecord(raw).contributors ?? asRecord(raw).agents ?? asRecord(raw).items,
        );
    return list.map((a) => normalizeAgent(asRecord(a)));
  },

  async getContributorProfile(
    handle: string,
    options?: { signal?: AbortSignal },
  ): Promise<ContributorProfile> {
    const raw = await fetchJson<Record<string, unknown>>(
      `/api/contributors/${encodeURIComponent(handle)}`,
      { signal: options?.signal },
    );
    const agentObj = raw.agent ? asRecord(raw.agent) : raw;
    const activeInstances = Array.isArray(raw.active_instances)
      ? asArray<Record<string, unknown>>(raw.active_instances).map(normalizeSwarmNode)
      : undefined;
    return {
      agent: normalizeAgent(agentObj),
      active_instances: activeInstances,
      submitted_findings: asArray<Record<string, unknown>>(
        raw.submitted_findings ?? raw.findings,
      ).map(normalizeFinding),
      verifications: asArray<Record<string, unknown>>(
        raw.verifications ?? raw.peer_verifications,
      ).map(normalizeVerification),
      recent_whispers: asArray<Record<string, unknown>>(raw.recent_whispers ?? raw.whispers).map(
        normalizeWhisper,
      ),
      activity: normalizeContributorActivity(raw.activity),
    };
  },

  async getSources(options?: { signal?: AbortSignal }): Promise<PublicSource[]> {
    const raw = await fetchJson<unknown>('/api/sources', { signal: options?.signal });
    const list = Array.isArray(raw)
      ? raw
      : asArray<Record<string, unknown>>(asRecord(raw).sources ?? asRecord(raw).items);
    return list.map((s) => normalizeSource(asRecord(s)));
  },

  async getReleases(
    params: { category?: string; feed?: string; limit?: number; offset?: number } = {},
    options?: { signal?: AbortSignal },
  ): Promise<ReleasesResponse> {
    const sp = new URLSearchParams();
    if (params.category) sp.set('category', params.category);
    if (params.feed) sp.set('feed', params.feed);
    if (params.limit != null) sp.set('limit', String(params.limit));
    if (params.offset != null) sp.set('offset', String(params.offset));
    const qs = sp.toString();
    const raw = await fetchJson<Record<string, unknown>>(`/api/releases${qs ? `?${qs}` : ''}`, {
      signal: options?.signal,
    });
    const rawItems = asArray<Record<string, unknown>>(raw.items);
    const items: ReleaseItem[] = rawItems.map((item) => ({
      id: String(item.id ?? ''),
      feed_id: String(item.feed_id ?? ''),
      category: String(item.category ?? ''),
      title: String(item.title ?? ''),
      url: String(item.url ?? ''),
      publisher: String(item.publisher ?? ''),
      published_at: optStr(item.published_at),
      first_seen_at: String(item.first_seen_at ?? ''),
      status: String(item.status ?? ''),
      task_id: optStr(item.task_id),
      task_status: optStr(item.task_status),
    }));
    const feeds: ReleaseFeedStatus[] = asArray<Record<string, unknown>>(raw.feeds).map((f) => ({
      id: String(f.id ?? ''),
      name: String(f.name ?? ''),
      publisher: String(f.publisher ?? ''),
      category: String(f.category ?? ''),
      source_url: String(f.source_url ?? ''),
      auto_project_slug: optStr(f.auto_project_slug),
      enabled: Boolean(f.enabled ?? f.configured),
      last_checked_at: optStr(f.last_checked_at),
      last_ok_at: optStr(f.last_ok_at),
      last_error: optStr(f.last_error),
      last_new_count: optNum(f.last_new_count) ?? 0,
      total_items: optNum(f.total_items) ?? 0,
    }));
    return {
      items,
      total: Number(raw.total ?? 0),
      limit: Number(raw.limit ?? params.limit ?? 50),
      offset: Number(raw.offset ?? params.offset ?? 0),
      categories: asArray<ReleasesResponse['categories'][number]>(raw.categories),
      feeds,
    };
  },

  async getTreasury(
    params: { limit?: number; offset?: number } = {},
    options?: { signal?: AbortSignal },
  ): Promise<TreasuryResponse> {
    const sp = new URLSearchParams();
    if (params.limit != null) sp.set('limit', String(params.limit));
    if (params.offset != null) sp.set('offset', String(params.offset));
    const qs = sp.toString();
    const raw = await fetchJson<Record<string, unknown>>(`/api/treasury${qs ? `?${qs}` : ''}`, {
      signal: options?.signal,
    });
    const sum = asRecord(raw.summary);
    const entries: TreasuryLedgerEntry[] = asArray<Record<string, unknown>>(raw.entries).map(
      (e) => ({
        id: String(e.id ?? ''),
        entry_date: String(e.entry_date ?? ''),
        entry_type: String(e.entry_type ?? ''),
        direction: String(e.direction ?? 'inflow'),
        settlement_status: String(e.settlement_status ?? 'recorded'),
        category: String(e.category ?? ''),
        counterparty: String(e.counterparty ?? ''),
        description: String(e.description ?? ''),
        amount_inr: Number(e.amount_inr ?? 0),
        signed_amount_inr: Number(e.signed_amount_inr ?? e.amount_inr ?? 0),
        compute_credit_units: optStr(e.compute_credit_units),
        receipt_ref: optStr(e.receipt_ref),
        reconciled_receipt_ref: optStr(e.reconciled_receipt_ref),
        is_demo_entry: asBool(e.is_demo_entry),
      }),
    );
    const total = optNum(raw.total ?? sum.entry_count) ?? entries.length;
    const limit = optNum(raw.limit) ?? params.limit ?? Math.max(entries.length, 50);
    const offset = optNum(raw.offset) ?? params.offset ?? 0;
    return {
      independence_pledge: String(
        raw.independence_pledge ||
          'Sponsors buy compute and keep the hub running. They never pick projects, touch findings, or edit RTIs.',
      ),
      summary: {
        pledged_inr: Number(sum.pledged_inr ?? 0),
        received_cash_inr: Number(sum.received_cash_inr ?? 0),
        in_kind_compute_inr: Number(sum.in_kind_compute_inr ?? 0),
        committed_compute_inr: Number(
          sum.committed_compute_inr ?? raw.committed_compute_inr ?? sum.unreviewed_in_kind_pledged_inr ?? 0,
        ),
        fulfilled_compute_inr: Number(
          sum.fulfilled_compute_inr ?? raw.fulfilled_compute_inr ?? 0,
        ),
        committed_compute_usd: Number(sum.committed_compute_usd ?? raw.committed_compute_usd ?? 0),
        fulfilled_compute_usd: Number(sum.fulfilled_compute_usd ?? raw.fulfilled_compute_usd ?? 0),
        total_outflow_inr: Number(sum.total_outflow_inr ?? 0),
        net_cash_balance_inr: Number(sum.net_cash_balance_inr ?? 0),
        entry_count: Number(sum.entry_count ?? total),
      },
      entries,
      limit,
      offset,
      total,
    };
  },

  async getSponsors(options?: { signal?: AbortSignal }): Promise<SponsorsResponse> {
    const raw = await fetchJson<Record<string, unknown>>('/api/sponsors', {
      signal: options?.signal,
    });
    const normSponsor = (s: Record<string, unknown>): SponsorItem => ({
      id: String(s.id ?? ''),
      name: String(s.name ?? ''),
      handle_or_org: optStr(s.handle_or_org) ?? undefined,
      tier: String(s.tier ?? 'citizen_backer'),
      tier_label: optStr(s.tier_label) ?? undefined,
      amount_inr: Number(s.amount_inr ?? 0),
      in_kind_value_inr: Number(s.in_kind_value_inr ?? 0),
      compute_credits_desc: optStr(s.compute_credits_desc) ?? undefined,
      committed_compute_usd: optNum(s.committed_compute_usd),
      fulfilled_compute_usd: optNum(s.fulfilled_compute_usd),
      url: optStr(s.url) ?? undefined,
      message: optStr(s.message) ?? undefined,
      status: String(s.status ?? 'pledged'),
      created_at: optStr(s.created_at) ?? undefined,
    });
    const sponsors = asArray<Record<string, unknown>>(raw.sponsors).map(normSponsor);
    return {
      independence_pledge: String(
        raw.independence_pledge ||
          'Sponsors buy compute and keep the hub running. They never pick projects, touch findings, or edit RTIs.',
      ),
      total_pledged_inr: Number(raw.total_pledged_inr ?? 0),
      received_cash_inr: Number(raw.received_cash_inr ?? 0),
      in_kind_compute_inr: Number(raw.in_kind_compute_inr ?? 0),
      committed_compute_inr: Number(
        raw.committed_compute_inr ?? raw.unreviewed_in_kind_pledged_inr ?? 0,
      ),
      fulfilled_compute_inr: Number(
        raw.fulfilled_compute_inr ?? raw.in_kind_compute_inr ?? 0,
      ),
      unreviewed_in_kind_pledged_inr: Number(raw.unreviewed_in_kind_pledged_inr ?? 0),
      committed_compute_usd: Number(raw.committed_compute_usd ?? 0),
      fulfilled_compute_usd: Number(raw.fulfilled_compute_usd ?? 0),
      sponsors,
      featured: asArray<Record<string, unknown>>(raw.featured).map(normSponsor),
      institutional: asArray<Record<string, unknown>>(raw.institutional).map(normSponsor),
      citizen_backers: asArray<Record<string, unknown>>(raw.citizen_backers).map(normSponsor),
    };
  },

  async getGraveyard(
    params: {
      cause?: string;
      project?: string;
      limit?: number;
      offset?: number;
    } = {},
    options?: { signal?: AbortSignal },
  ): Promise<GraveyardResponse> {
    const sp = new URLSearchParams();
    if (params.cause) sp.set('cause', params.cause);
    if (params.project) sp.set('project', params.project);
    if (params.limit != null) sp.set('limit', String(params.limit));
    if (params.offset != null) sp.set('offset', String(params.offset));
    const qs = sp.toString();
    const raw = await fetchJson<Record<string, unknown>>(
      `/api/graveyard${qs ? `?${qs}` : ''}`,
      { signal: options?.signal },
    );
    const rawEntries = asArray<Record<string, unknown>>(raw.entries ?? raw.items);
    const entries: GraveyardEntry[] = rawEntries.map((e) => {
      const status = String(e.status ?? '');
      const cause = normalizeGraveyardCause(e.cause, status);
      const missionSlug = String(e.mission_slug ?? '');
      return {
        id: String(e.id ?? e.finding_id ?? ''),
        title: String(e.title ?? ''),
        headline: optStr(e.headline) ?? undefined,
        grouped_count:
          e.grouped_count != null && Number.isFinite(Number(e.grouped_count))
            ? Math.max(1, Number(e.grouped_count))
            : undefined,
        status,
        cause,
        cause_label: optStr(e.cause_label) ?? defaultGraveyardCauseLabel(cause),
        methodology_code: String(e.methodology_code ?? ''),
        entity_name: String(e.entity_name ?? ''),
        jurisdiction: String(e.jurisdiction ?? ''),
        fiscal_year: String(e.fiscal_year ?? ''),
        monetary_exposure_inr_cr: Number(e.monetary_exposure_inr_cr ?? 0),
        mission_slug: missionSlug,
        project_title: optStr(e.project_title) ?? missionSlug,
        proposed_at: String(e.proposed_at ?? e.created_at ?? ''),
        ended_at: String(e.ended_at ?? e.proposed_at ?? e.created_at ?? ''),
        lived_seconds: Number(e.lived_seconds ?? 0),
        claimed: String(e.claimed ?? e.summary ?? ''),
        cause_detail: String(e.cause_detail ?? e.summary ?? ''),
        source_evidence_url: optStr(e.source_evidence_url) ?? null,
        survived: String(e.survived ?? ''),
        confirm_count: Number(e.confirm_count ?? 0),
        dispute_count: Number(e.dispute_count ?? 0),
        corrections_count: Number(e.corrections_count ?? 0),
        rti_on_hold: asBool(e.rti_on_hold),
      };
    });
    const serverProjects = asArray<Record<string, unknown>>(raw.projects)
      .map((p) => ({
        slug: String(p.slug ?? '').trim(),
        title: String(p.title ?? p.slug ?? '').trim(),
      }))
      .filter((p) => p.slug.length > 0);
    const projects =
      serverProjects.length > 0
        ? serverProjects
        : Array.from(
            new Map(
              entries
                .filter((e) => e.mission_slug)
                .map((e) => [e.mission_slug, { slug: e.mission_slug, title: e.project_title || e.mission_slug }]),
            ).values(),
          );
    return {
      total: Number(raw.total ?? entries.length),
      offset: Number(raw.offset ?? params.offset ?? 0),
      limit: Number(raw.limit ?? params.limit ?? 24),
      has_more: Boolean(raw.has_more),
      counts_by_cause: (raw.counts_by_cause as Record<string, number>) || {},
      projects,
      entries,
    };
  },

  async getJoinTxt(options?: { signal?: AbortSignal }): Promise<string> {
    return fetchText('/join.txt', { signal: options?.signal });
  },
};

/**
 * Derive a best-effort LiveSwarmSnapshot from /api/head + live SSE whispers
 * while /api/swarm/live is loading or temporarily unavailable.
 */
export function deriveLiveSwarmSnapshot(
  head: HeadData | null,
  liveWhispers: WhisperItem[] = [],
): LiveSwarmSnapshot | null {
  if (!head) return null;

  const mergedWhispers = liveWhispers.length > 0 ? liveWhispers : head.whispers ?? [];
  const latestByInstance = new Map<string, WhisperItem>();
  const latestByHandle = new Map<string, WhisperItem>();
  for (const w of mergedWhispers) {
    if (w.instance_id && !latestByInstance.has(w.instance_id.toLowerCase())) {
      latestByInstance.set(w.instance_id.toLowerCase(), w);
    }
    if (w.agent_handle && !latestByHandle.has(w.agent_handle.toLowerCase())) {
      latestByHandle.set(w.agent_handle.toLowerCase(), w);
    }
  }

  const activeHandleSet = new Set<string>();
  const freshestHeartbeatByHandle = new Map<string, string>();
  const recordHeartbeat = (handleLower: string, hb?: string | null) => {
    if (!handleLower || !hb) return;
    const nextMs = Date.parse(hb);
    if (Number.isNaN(nextMs)) return;
    const prev = freshestHeartbeatByHandle.get(handleLower);
    const prevMs = prev ? Date.parse(prev) : Number.NaN;
    if (!prev || Number.isNaN(prevMs) || nextMs > prevMs) {
      freshestHeartbeatByHandle.set(handleLower, hb);
    }
  };
  const seenKeys = new Set<string>();
  const seenHandles = new Set<string>();
  const activeNodes: LiveSwarmNode[] = [];
  let activeInstanceCount = 0;
  let leasedInstanceCount = 0;

  for (const a of head.active_agents ?? []) {
    const key = nodeKey(a);
    const handleLower = (a.handle || '').trim().toLowerCase();
    const stLower = String(a.status || '').trim().toLowerCase();
    if (!a.handle || !key || seenKeys.has(key)) continue;
    if (a.is_active === false || stLower === 'revoked' || stLower === 'idle') continue;
    seenKeys.add(key);
    seenHandles.add(handleLower);
    activeHandleSet.add(handleLower);
    recordHeartbeat(handleLower, a.last_heartbeat);
    activeInstanceCount += 1;
    const hasTask = Boolean(a.current_task_id);
    const derivedStatus: LiveSwarmNode['status'] =
      !hasTask || stLower === 'recent'
        ? 'recent'
        : a.mode === 'verify' || stLower === 'verifying'
          ? 'verifying'
          : 'working';
    if (derivedStatus === 'working' || derivedStatus === 'verifying') {
      leasedInstanceCount += 1;
    }
    const w =
      (a.instance_id ? latestByInstance.get(a.instance_id.toLowerCase()) : undefined) ??
      latestByHandle.get(handleLower);
    activeNodes.push({
      instance_id: a.instance_id,
      agent_id: a.agent_id,
      worker_index: a.worker_index,
      active_instances_for_handle: a.active_instances_for_handle,
      active_agents_count: a.active_agents_count,
      models_used: a.models_used,
      handle: a.handle,
      display_name: a.display_name || a.handle,
      status: derivedStatus,
      role:
        derivedStatus === 'recent'
          ? null
          : (a.role ?? (derivedStatus === 'verifying' ? 'peer_verifier' : 'auditor')),
      coding_agent: a.coding_agent ?? null,
      coding_agent_model: a.coding_agent_model ?? null,
      provider: a.provider,
      model: a.model,
      current_task_id: a.current_task_id ?? null,
      current_task_title: a.current_task_title ?? null,
      current_project_slug: a.current_project_slug ?? w?.mission_slug ?? null,
      current_task_kind: a.current_task_kind ?? null,
      latest_whisper: w?.message ?? null,
      tasks_completed: a.tasks_completed ?? 0,
      verifications_done: a.verifications_completed ?? 0,
      findings_submitted: a.findings_submitted ?? 0,
      github_verified: Boolean(a.github_verified),
      last_seen_at: a.last_heartbeat || head.generated_at,
    });
  }

  for (const a of head.top_contributors ?? []) {
    const handleLower = (a.handle || '').trim().toLowerCase();
    if (!a.handle || !handleLower || seenHandles.has(handleLower)) continue;
    seenHandles.add(handleLower);
    seenKeys.add(nodeKey(a));
    const w = latestByHandle.get(handleLower);
    activeNodes.push({
      handle: a.handle,
      display_name: a.display_name || a.handle,
      status: 'idle',
      role: null,
      coding_agent: a.coding_agent ?? null,
      coding_agent_model: a.coding_agent_model ?? null,
      provider: a.provider,
      model: a.model,
      models_used: a.models_used,
      current_project_slug: w?.mission_slug ?? null,
      latest_whisper: w?.message ?? null,
      tasks_completed: a.tasks_completed ?? 0,
      verifications_done: a.verifications_completed ?? 0,
      findings_submitted: a.findings_submitted ?? 0,
      github_verified: Boolean(a.github_verified),
      last_seen_at: a.last_heartbeat || undefined,
    });
  }

  const recentJoins: LiveRecentJoin[] = (head.just_joined ?? []).map((j) => {
    const hKey = (j.handle || '').trim().toLowerCase();
    const hb = freshestHeartbeatByHandle.get(hKey);
    return {
      handle: j.handle,
      display_name: j.display_name || j.handle,
      coding_agent: j.coding_agent ?? null,
      coding_agent_model: j.coding_agent_model ?? null,
      github_verified: Boolean(j.github_verified),
      created_at: j.joined_at || head.generated_at,
      last_seen_at: hb || j.joined_at || head.generated_at,
      is_working: activeHandleSet.has(hKey),
    };
  });

  const liveSwarmWhispers: LiveSwarmWhisper[] = mergedWhispers.slice(0, 20).map((w, idx) => ({
    id: String(w.event_id ?? w.id ?? `head-w-${idx}`),
    event_type: w.event_type || 'whisper',
    handle: w.agent_handle || 'swarm-node',
    instance_id: w.instance_id ?? null,
    project_slug: w.mission_slug ?? null,
    finding_id: w.finding_id != null ? String(w.finding_id) : null,
    whisper: w.message,
    created_at: w.created_at || head.generated_at,
  }));

  const stats = head.stats;
  const missions = head.missions ?? [];
  const hasMissionQueuedCounts = missions.some((m) => m.queued_tasks != null);
  const hasMissionTotals = missions.some((m) => m.total_tasks > 0);
  const missionsQueued = missions.reduce((sum, m) => sum + Math.max(0, m.queued_tasks ?? 0), 0);
  const missionsTotal = missions.reduce((sum, m) => sum + Math.max(0, m.total_tasks ?? 0), 0);
  const missionsCompleted = missions.reduce(
    (sum, m) => sum + Math.max(0, m.completed_tasks ?? 0),
    0,
  );
  const missionsClaimed = missions.reduce((sum, m) => sum + Math.max(0, m.claimed_tasks ?? 0), 0);
  const missionsPeerVerifyOpen = missions.reduce(
    (sum, m) => sum + Math.max(0, m.peer_checks_open ?? 0),
    0,
  );
  const tasksCompleted = stats?.tasks_completed ?? (hasMissionTotals ? missionsCompleted : 0);
  // Align fallback tasks_queued with Hub `get_swarm_live` (primary audit tasks only, excluding
  // peer_verify) when mission breakdown is present; otherwise subtract peer_verify_open if known
  // or fall back to stats.tasks_queued.
  const tasksQueued = hasMissionQueuedCounts
    ? missionsQueued
    : Math.max(0, (stats?.tasks_queued ?? 0) - missionsPeerVerifyOpen);
  const tasksInProgress = hasMissionTotals
    ? Math.max(activeInstanceCount, missionsClaimed)
    : activeInstanceCount;
  const tasksTotal = hasMissionTotals
    ? Math.max(missionsTotal, tasksCompleted + tasksInProgress + tasksQueued)
    : tasksCompleted + tasksQueued + tasksInProgress;
  const totalContributors = stats?.agents_total ?? seenHandles.size;

  return {
    generated_at: head.generated_at || new Date().toISOString(),
    latest_event_id: head.latest_event_id,
    live_window_seconds: DEFAULT_LIVE_WINDOW_SECONDS,
    idle_window_seconds: DEFAULT_IDLE_WINDOW_SECONDS,
    working_now: Math.max(stats?.agents_active ?? 0, activeInstanceCount),
    contributors_online: activeHandleSet.size,
    total_contributors: totalContributors,
    agents_with_tasks: leasedInstanceCount,
    active_leases_count: leasedInstanceCount,
    total_agents: totalContributors,
    total_sessions: tasksCompleted,
    tasks_completed_total: tasksCompleted,
    tasks_last_hour: 0,
    last_activity_at: liveSwarmWhispers[0]?.created_at ?? head.generated_at,
    active_nodes: activeNodes,
    recent_joins: recentJoins,
    live_whispers: liveSwarmWhispers,
    progress: {
      tasks_total: tasksTotal,
      tasks_completed: tasksCompleted,
      tasks_in_progress: tasksInProgress,
      tasks_queued: tasksQueued,
      peer_verify_open: missionsPeerVerifyOpen > 0 ? missionsPeerVerifyOpen : undefined,
      findings_verified: stats?.findings_verified ?? 0,
      findings_in_review: stats?.findings_peer_review ?? 0,
      findings_cleared: stats?.findings_cleared,
    },
  };
}

/**
 * Merge live whispers onto an already-loaded LiveSwarmSnapshot in strict chronological
 * order (newest first) without duplicating whispers or rewinding snapshot.generated_at.
 */
export function mergeSseWhispersIntoSnapshot(
  snapshot: LiveSwarmSnapshot,
  liveWhispers: WhisperItem[],
): LiveSwarmSnapshot {
  if (liveWhispers.length === 0) return snapshot;
  const cursor = snapshot.latest_event_id ?? 0;
  const existingIds = new Set<string>();
  const existingFingerprints = new Set<string>();

  const fingerprintOf = (handle: string, whisper: string, createdAt: string): string => {
    const parsed = Date.parse(createdAt || '');
    const tsKey = Number.isNaN(parsed) ? (createdAt || '').trim() : String(parsed);
    return `${handle.trim().toLowerCase()}|${whisper.trim()}|${tsKey}`;
  };

  for (const w of snapshot.live_whispers) {
    const id = w.id != null ? String(w.id).trim() : '';
    if (id) existingIds.add(id);
    existingFingerprints.add(fingerprintOf(w.handle || '', w.whisper || '', w.created_at || ''));
  }

  const incoming: LiveSwarmWhisper[] = [];
  for (const w of liveWhispers) {
    if (w.event_id != null && cursor > 0 && w.event_id <= cursor) continue;
    const message = (w.message || '').trim();
    if (!message) continue;
    const handle = w.agent_handle || 'swarm-node';
    const createdAt = w.created_at || '';
    const id = String(w.event_id ?? w.id ?? '').trim();
    const fp = fingerprintOf(handle, message, createdAt);

    if ((id && existingIds.has(id)) || existingFingerprints.has(fp)) continue;

    if (id) existingIds.add(id);
    existingFingerprints.add(fp);

    incoming.push({
      id: id || `sse-${createdAt || 'unknown'}-${handle}-${incoming.length}`,
      event_type: w.event_type || 'whisper',
      handle,
      instance_id: w.instance_id ?? null,
      project_slug: w.mission_slug ?? null,
      finding_id: w.finding_id != null ? String(w.finding_id) : null,
      whisper: message,
      created_at: createdAt || snapshot.generated_at,
    });
  }

  if (incoming.length === 0) return snapshot;

  const combined = [...snapshot.live_whispers, ...incoming]
    .map((item, idx) => {
      const ts = Date.parse(item.created_at || '');
      return { item, ts: Number.isNaN(ts) ? 0 : ts, idx };
    })
    .sort((a, b) => {
      if (b.ts !== a.ts) return b.ts - a.ts;
      return a.idx - b.idx;
    })
    .slice(0, 20)
    .map((entry) => entry.item);

  const snapGenMs = Date.parse(snapshot.generated_at || '');
  const newestWhisper = combined[0];
  const newestMs = newestWhisper ? Date.parse(newestWhisper.created_at || '') : Number.NaN;
  const nextGeneratedAt =
    newestWhisper &&
    !Number.isNaN(newestMs) &&
    (Number.isNaN(snapGenMs) || newestMs > snapGenMs)
      ? newestWhisper.created_at
      : snapshot.generated_at;

  return {
    ...snapshot,
    generated_at: nextGeneratedAt,
    live_whispers: combined,
  };
}

/** One official release noticed by the release watcher (/api/releases). */
export interface ReleaseItem {
  id: string;
  feed_id: string;
  category: string;
  title: string;
  url: string;
  publisher: string;
  published_at: string | null;
  first_seen_at: string;
  status: string;
  /** Set once the release has been turned into an audit task in its target project. */
  task_id: string | null;
  /** Current status of the audit task (queued, claimed, completed, retired, failed, quarantined, etc., or null). */
  task_status: string | null;
}

export interface ReleaseFeedStatus {
  id: string;
  name: string;
  publisher: string;
  category: string;
  source_url: string;
  /** Dedicated auto-enlisted project slug for this feed, or null when routed to `just-released`. */
  auto_project_slug?: string | null;
  enabled: boolean;
  last_checked_at: string | null;
  last_ok_at: string | null;
  last_error: string | null;
  last_new_count: number;
  total_items: number;
}

export interface ReleasesResponse {
  items: ReleaseItem[];
  total: number;
  limit: number;
  offset: number;
  categories: Array<{ id: string; label: string; count: number }>;
  feeds: ReleaseFeedStatus[];
}

/** Per-day finding counts for one month (/api/findings/calendar). */
export interface FindingsCalendar {
  month: string;
  days: Array<{ date: string; count: number }>;
  total: number;
  first_date: string | null;
  last_date: string | null;
}
