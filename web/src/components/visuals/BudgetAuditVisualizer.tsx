import { BarChart3 } from 'lucide-react';
import { useId, useMemo, useState } from 'react';
import {
  ACTION_TAGS,
  FINDING_TAGS,
  TASK_TAGS,
  getFindingDisplayTag,
  getWorkTypeTag,
} from '../../lib/tags';
import type { FindingItem, MissionItem, ProjectVisualSummary, VisualBudgetDivergence } from '../../types';
import { formatInrCr } from '../../utils';
import {
  calcPct,
  fmtCount,
  fmtPct,
  safeNum,
  formatSignedPct,
  formatChartInr,
  plainFiscalYear,
} from './shared';

const VERIFIED = new Set(['verified', 'corrected', 'rti_filed', 'official_response_logged']);
const IN_REVIEW = new Set(['raw_lead', 'peer_review', 'needs_adjudication']);
const EXCLUDED_EDITORIAL = new Set([
  'under_review',
  'under_editorial_review',
  'editorial_review',
  'quarantined',
  'retracted',
  'retracted_false_positive',
  'withheld',
]);

function activeRow(row: Pick<FindingItem, 'editorial_status' | 'is_demo_sample' | 'quarantined'> & {
  status: string;
}) {
  if (!row || row.is_demo_sample || row.quarantined) return false;
  const status = String(row.status || '').trim().toLowerCase();
  const editorial = String(row.editorial_status || '').trim().toLowerCase();
  return (VERIFIED.has(status) || IN_REVIEW.has(status))
    && !EXCLUDED_EDITORIAL.has(editorial);
}

function finite(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

// Older summaries only carry crore amounts rounded to two decimal places.
function amountInr(rupees: unknown, crores: unknown): number | null {
  const legacy = finite(crores);
  const amount = finite(rupees) ?? (legacy == null ? null : finite(legacy * 1e7));
  return amount != null && amount >= 0 ? amount : null;
}

function varianceRow(row: VisualBudgetDivergence) {
  const equal = row.rule_triggered === 'P1-RE-EQUALS-BE';
  const pct = equal ? null : finite(row.pct_difference);
  const threshold = pct == null ? null : finite(row.threshold_pct);
  const comparison = typeof row.compare === 'string' && /^[a-z0-9_]+_vs_[a-z0-9_]+$/i.test(row.compare)
    ? row.compare.toUpperCase().replace('_VS_', ' vs ').replaceAll('_', ' ')
    : '';
  return {
    ...row,
    status: String(row.status).trim().toLowerCase(),
    pct,
    threshold: threshold != null && threshold >= 0 ? threshold : null,
    exposure: amountInr(row.monetary_exposure_inr, row.monetary_exposure_inr_cr),
    comparison,
    equal,
  };
}

/* ---------- 3A. P1 / Budget Audit Divergence & Force Coverage ---------- */

export function BudgetAuditVisualizer({
  mission,
  visualSummary,
  findings = [],
  onSelectFinding,
}: {
  mission: MissionItem;
  visualSummary?: ProjectVisualSummary;
  findings?: FindingItem[];
  onSelectFinding?: (id: string | number) => void;
}) {
  const [hoveredDivIdx, setHoveredDivIdx] = useState<number | null>(null);
  const [hoveredGroupIdx, setHoveredGroupIdx] = useState<number | null>(null);
  const tooltipBaseId = useId();

  const budget = visualSummary?.budget_audit;
  const methodCode = (visualSummary?.methodology_code || mission.methodology_code || '')
    .trim()
    .toUpperCase();
  const isM5 = methodCode === 'M5';
  const workTag = getWorkTypeTag(undefined, mission.methodology_code);

  const divergences = useMemo(() => {
    if (budget) {
      const findingById = new Map<string, FindingItem>();
      for (const f of Array.isArray(findings) ? findings : []) {
        if (f && f.id != null) findingById.set(String(f.id), f);
      }
      const rows = Array.isArray(budget.top_divergences) ? budget.top_divergences : [];
      return rows
        .map((row) => {
          const match = findingById.get(String(row.finding_id));
          if (!match) return row;
          return {
            ...row,
            editorial_status: row.editorial_status ?? match.editorial_status,
            quorum_stale: row.quorum_stale ?? match.quorum_stale,
            quarantined: row.quarantined ?? match.quarantined,
            is_demo_sample: row.is_demo_sample ?? match.is_demo_sample,
          };
        })
        .filter(activeRow)
        .slice(0, 12)
        .map(varianceRow);
    }
    return (Array.isArray(findings) ? findings : [])
      .filter(activeRow)
      .map((f) => {
        const metrics = f.anomaly_metrics;
        const pct = finite(metrics?.pct_difference) ?? (isM5 ? finite(metrics?.unspent_pct) : null);
        return varianceRow({
          finding_id: String(f.id),
          entity_name: f.entity_name || f.jurisdiction || 'Public authority',
          title: f.title,
          pct_difference: pct,
          compare: typeof metrics?.compare === 'string' ? metrics.compare : null,
          threshold_pct: finite(metrics?.threshold_pct),
          monetary_exposure_inr: f.monetary_exposure_inr,
          status: f.status,
          editorial_status: f.editorial_status,
          quorum_stale: f.quorum_stale,
          severity: f.severity,
          fiscal_year: f.fiscal_year,
          rule_triggered: f.rule_triggered,
        });
      })
      .sort((a, b) => (b.exposure ?? 0) - (a.exposure ?? 0) || a.finding_id.localeCompare(b.finding_id))
      .slice(0, 12);
  }, [budget, findings, isM5]);

  const groups = Array.isArray(budget?.groups) ? budget.groups : [];
  const verifiedCount = Math.max(0, safeNum(budget ? budget.verified_count : mission.verified_findings_count));
  const peerReviewCount = Math.max(0, safeNum(budget ? budget.peer_review_count : mission.peer_review_count));
  const clearedCount = Math.max(0, safeNum(budget ? budget.cleared_count : mission.cleared_count));
  const disputedCount = Math.max(0, safeNum(budget?.disputed_count));
  const verifiedExposure = amountInr(budget?.verified_exposure_inr, budget?.verified_exposure_inr_cr);
  const reportedExposure = amountInr(budget?.total_exposure_inr, budget?.total_exposure_inr_cr);
  const auditedVolumeCr = budget ? 0 : safeNum(mission.unique_coverage_inr_cr ?? mission.monetary_audited_inr_cr);

  const hasPctValues = divergences.some((row) => row.pct != null);
  const maxAbsPct = Math.max(1, ...divergences.map((row) => Math.max(Math.abs(row.pct ?? 0), row.threshold ?? 0)));
  const maxExposure = Math.max(1, ...divergences.map((row) => row.exposure ?? 0));

  return (
    <section className="card card-pad pv-results pv-budget-results" aria-label="Budget audit visual results">
      <div className="pv-results-head">
        <div className="pv-results-title-wrap">
          <span className="kicker">
            <BarChart3 size={12} aria-hidden="true" />
            Live results · {workTag.label}
          </span>
          <h2 className="pv-results-title">
            {isM5 ? 'Fiscal pacing & budget variances' : 'Budget variances & force coverage'}
          </h2>
        </div>

        <div className="pv-summary-pills tabular">
          <span className={FINDING_TAGS.verified.badgeClass}>
            {verifiedCount.toLocaleString('en-IN')} {FINDING_TAGS.verified.label}
          </span>
          <span className={FINDING_TAGS.in_review.badgeClass}>
            {peerReviewCount.toLocaleString('en-IN')} {FINDING_TAGS.in_review.label}
          </span>
          <span className={FINDING_TAGS.cleared.badgeClass}>
            {clearedCount.toLocaleString('en-IN')} {FINDING_TAGS.cleared.label}
          </span>
          {disputedCount > 0 ? (
            <span className={FINDING_TAGS.disputed.badgeClass}>
              {disputedCount.toLocaleString('en-IN')} {FINDING_TAGS.disputed.label}
            </span>
          ) : null}
          {verifiedExposure != null ? (
            <>
              {verifiedExposure > 0 ? (
                <span className="tag-mono">{formatChartInr(verifiedExposure)} verified</span>
              ) : null}
              {reportedExposure != null && reportedExposure > verifiedExposure ? (
                <span className="tag-mono">
                  {formatChartInr(reportedExposure)} reported exposure
                  {verifiedCount === 0 ? ' (0 verified)' : ' total'}
                </span>
              ) : null}
            </>
          ) : reportedExposure != null && reportedExposure > 0 ? (
            <span className="tag-mono">
              {verifiedCount === 0
                ? `${formatChartInr(reportedExposure)} reported exposure (0 verified)`
                : peerReviewCount > 0
                  ? `${formatChartInr(reportedExposure)} reported exposure (${verifiedCount.toLocaleString('en-IN')} verified)`
                  : `${formatChartInr(reportedExposure)} verified`}
            </span>
          ) : auditedVolumeCr > 0 ? (
            <span className="tag-mono">{formatInrCr(auditedVolumeCr)} audited</span>
          ) : null}
        </div>
      </div>

      <div className="pv-results-split">
        {/* Divergence Bar Chart */}
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>Top budget variances</h3>
            <div className="pv-mini-legend">
              <span>
                <i className="pv-dot pv-dot--verified" /> {FINDING_TAGS.verified.label}
              </span>
              <span>
                <i className="pv-dot pv-dot--review" /> {FINDING_TAGS.in_review.label}
              </span>
            </div>
          </div>

          {divergences.length > 0 ? (
            <div className="pv-div-list" onMouseLeave={() => setHoveredDivIdx(null)}>
              {divergences.map((item, idx) => {
                const findingTag = getFindingDisplayTag(item);
                const barKind =
                  !item.quorum_stale &&
                  findingTag !== FINDING_TAGS.recheck_pending &&
                  (findingTag === FINDING_TAGS.verified ||
                    findingTag === FINDING_TAGS.editorial_verified ||
                    findingTag === FINDING_TAGS.corrected ||
                    findingTag === ACTION_TAGS.rti_filed ||
                    findingTag === ACTION_TAGS.official_reply)
                    ? 'verified'
                    : 'review';
                const exposure = item.exposure ?? 0;
                const widthPct = item.pct != null
                  ? (Math.abs(item.pct) / maxAbsPct) * 100
                  : hasPctValues ? 0 : (exposure / maxExposure) * 100;
                const thresholdLabel = item.threshold == null ? '' : `${item.threshold}% variance threshold`;
                const value = item.equal ? 'RE = BE' : item.pct != null
                  ? formatSignedPct(item.pct, 2)
                  : exposure > 0 ? formatChartInr(exposure) : '—';
                const secondary = item.pct != null && exposure > 0 ? formatChartInr(exposure) : '';
                const displayFy = item.fiscal_year ? `FY ${plainFiscalYear(item.fiscal_year)}` : '';
                const meta = [displayFy, item.equal ? 'Identical estimates' : item.comparison].filter(Boolean).join(' · ');
                const accessible = [item.entity_name, value, secondary, meta, thresholdLabel, findingTag.label].filter(Boolean).join(', ');
                const isHovered = hoveredDivIdx === idx;
                const divTooltipId = `${tooltipBaseId}-div-${idx}`;

                const rowInner = (
                  <>
                    <span className="pv-div-label">
                      <span className="pv-div-entity">{item.entity_name}</span>
                      <span className="pv-div-meta">
                        {meta || (!thresholdLabel && (item.rule_triggered || findingTag.label))}
                        {thresholdLabel ? <span className="pv-budget-threshold">{thresholdLabel}</span> : null}
                      </span>
                    </span>

                    <span className="pv-div-track" aria-hidden="true" hidden={item.pct == null && widthPct === 0}>
                      {item.threshold != null ? (
                        <span
                          className="pv-div-threshold"
                          style={{ left: `${(item.threshold / maxAbsPct) * 100}%` }}
                          title={thresholdLabel}
                        />
                      ) : null}
                      {widthPct > 0 ? (
                        <span
                          className={`pv-div-bar pv-div-bar--${barKind}`}
                          style={{ width: `${widthPct}%` }}
                        />
                      ) : null}
                    </span>

                    <span className="pv-div-val tabular">
                      <strong>{value}</strong>
                      {secondary ? <span className="pv-div-exposure">{secondary}</span> : null}
                    </span>
                  </>
                );

                return (
                  <div key={`${item.finding_id}-${idx}`} className="pv-div-row-wrap">
                    {isHovered ? (
                      <div id={divTooltipId} className="pv-tooltip pv-tooltip--bar" role="tooltip">
                        <div className="pv-tooltip-title">{item.title}</div>
                        <div className="pv-tooltip-row tabular">
                          <span>{item.entity_name}</span>
                          {displayFy ? <span>· {displayFy}</span> : null}
                        </div>
                        <div className="pv-tooltip-row tabular">
                          <strong>{item.pct != null ? 'Variance ' : ''}{value}</strong>
                          {secondary ? <span>{secondary}</span> : null}
                          {thresholdLabel ? <span>{thresholdLabel}</span> : null}
                          <span>{findingTag.label}</span>
                          {item.rule_triggered ? <span>· {item.rule_triggered}</span> : null}
                        </div>
                        {onSelectFinding ? (
                          <div className="pv-tooltip-hint">Click to inspect full finding dossier</div>
                        ) : null}
                      </div>
                    ) : null}

                    {onSelectFinding ? (
                      <button
                        type="button"
                        className={`pv-div-row${isHovered ? ' is-hovered' : ''} is-clickable`}
                        aria-describedby={isHovered ? divTooltipId : undefined}
                        onMouseEnter={() => setHoveredDivIdx(idx)}
                        onFocus={() => setHoveredDivIdx(idx)}
                        onBlur={() => setHoveredDivIdx(null)}
                        onKeyDown={(e) => {
                          if (e.key === 'Escape') setHoveredDivIdx(null);
                        }}
                        onClick={() => onSelectFinding(item.finding_id)}
                        aria-label={accessible}
                      >
                        {rowInner}
                      </button>
                    ) : (
                      <div
                        className={`pv-div-row${isHovered ? ' is-hovered' : ''}`}
                        onMouseEnter={() => setHoveredDivIdx(idx)}
                        onMouseLeave={() => setHoveredDivIdx(null)}
                      >
                        {rowInner}
                      </div>
                    )}
                  </div>
                );
              })}
              <div className="pv-axis-note">
                {hasPctValues ? 'Bars show absolute percentage changes. ' : 'Bars show reported amounts. '}
                {divergences.some((row) => row.threshold != null)
                  ? 'Each vertical line marks the review threshold for that comparison.'
                  : null}
              </div>
            </div>
          ) : (
            <div className="pv-empty-box">
              {isM5
                ? 'No fiscal-pacing variances reported yet. This chart covers budget changes and the timing of spending.'
                : 'No budget divergences reported yet. This chart covers police spending under MH 2055 & 4055.'}
            </div>
          )}
        </div>

        {/* Coverage by Category */}
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>{isM5 ? 'Coverage by department / demand' : 'Coverage by force category'}</h3>
            <span className="pv-chart-note">Hover bar for exact %</span>
          </div>

          {groups.length > 0 ? (
            <div className="pv-group-list" onMouseLeave={() => setHoveredGroupIdx(null)}>
              {groups.map((grp, idx) => {
                const isHovered = hoveredGroupIdx === idx;
                const grpDone = Math.max(0, safeNum(grp.done, 0));
                const grpTotal = Math.max(0, safeNum(grp.total, 0));
                const remaining = Math.max(0, grpTotal - grpDone);
                const exactPct =
                  grpTotal > 0 ? calcPct(grpDone, grpTotal) : Math.max(0, Math.min(100, safeNum(grp.pct, 0)));
                const groupTooltipId = `${tooltipBaseId}-grp-${idx}`;

                return (
                  <div
                    key={grp.label}
                    className={`pv-group-row${isHovered ? ' is-hovered' : ''}`}
                    tabIndex={0}
                    role="note"
                    aria-describedby={isHovered ? groupTooltipId : undefined}
                    aria-label={`${grp.label}: ${grpDone} of ${grpTotal} ${TASK_TAGS.done.label} (${fmtPct(exactPct)})`}
                    onMouseEnter={() => setHoveredGroupIdx(idx)}
                    onFocus={() => setHoveredGroupIdx(idx)}
                    onBlur={() => setHoveredGroupIdx(null)}
                    onKeyDown={(e) => {
                      if (e.key === 'Escape') setHoveredGroupIdx(null);
                    }}
                  >
                    {isHovered ? (
                      <div id={groupTooltipId} className="pv-tooltip pv-tooltip--bar" role="tooltip">
                        <strong>{grp.label}:</strong>{' '}
                        <span className="tabular">
                          {fmtCount(grpDone)} / {fmtCount(grpTotal)} ·{' '}
                          {fmtPct(exactPct)} {TASK_TAGS.done.label} (
                          {fmtCount(remaining)} {TASK_TAGS.open.label})
                        </span>
                      </div>
                    ) : null}

                    <div className="pv-group-head">
                      <span className="pv-group-label">{grp.label}</span>
                      <span className="pv-group-stat tabular">
                        <strong>{fmtPct(exactPct)}</strong> ({fmtCount(grpDone)}/{fmtCount(grpTotal)})
                      </span>
                    </div>
                    <div className="pv-hbar-track">
                      <span
                        className="pv-hbar-fill"
                        style={{ width: `${exactPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="pv-empty-box">
              {isM5
                ? 'Department coverage updates automatically once fiscal pacing tasks are categorised.'
                : 'Force category coverage updates automatically once budget tasks are categorised.'}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}


export default BudgetAuditVisualizer;
