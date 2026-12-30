import type { AuditFrequency, MissionItem } from '../types';

export const RECURRING_FREQUENCIES = ['daily', 'weekly', 'monthly', 'quarterly', 'yearly'] as const;

export const FREQUENCY_LABELS: Record<AuditFrequency, string> = {
  one_time: 'One-time',
  daily: 'Daily',
  weekly: 'Weekly',
  monthly: 'Monthly',
  quarterly: 'Quarterly',
  yearly: 'Yearly',
};

/** `recurring` covers every repeating frequency; the rest match one value. */
export type ScheduleFilter = 'all' | 'recurring' | AuditFrequency;

export function toAuditFrequency(raw: unknown): AuditFrequency | undefined {
  return typeof raw === 'string' && Object.hasOwn(FREQUENCY_LABELS, raw)
    ? (raw as AuditFrequency)
    : undefined;
}

export function parseScheduleParam(search: string): ScheduleFilter {
  const raw = (new URLSearchParams(search).get('schedule') || '').trim().toLowerCase();
  return raw === 'recurring' ? raw : (toAuditFrequency(raw) ?? 'all');
}

export function isRecurringAudit(
  mission: Pick<MissionItem, 'audit_frequency'> | { audit_frequency?: AuditFrequency } | null | undefined,
): boolean {
  return Boolean(mission?.audit_frequency && mission.audit_frequency !== 'one_time');
}

export function matchesSchedule(
  mission: Pick<MissionItem, 'audit_frequency'>,
  filter: ScheduleFilter,
): boolean {
  if (filter === 'all') return true;
  if (!mission.audit_frequency) return false;
  if (filter === 'recurring') return mission.audit_frequency !== 'one_time';
  return mission.audit_frequency === filter;
}
