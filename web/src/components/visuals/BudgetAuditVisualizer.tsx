import { BarChart3 } from 'lucide-react';
import { useId, useMemo, useState } from 'react';
import {
  FINDING_TAGS,
  TASK_TAGS,
  getFindingTag,
  getWorkTypeTag,
} from '../../lib/tags';
import type { FindingItem, MissionItem, ProjectVisualSummary } from '../../types';
import { formatInrCr } from '../../utils';
import {
  calcPct,
  fmtCount,
  fmtPct,
  safeNum,
  formatSignedPct,
  extractNumericMetric,
  plainFiscalYear,
  isExcludedEditorialFinding,
} from './shared';

const EXCLUDED_BUDGET_VARIANCE_STATUSES = new Set([
  'cleared',
  'resolved_explained',
  'disputed',
  'under_review',
]);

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
  const thresholdPct = isM5 ? 25 : 20;
  const workTag = getWorkTypeTag(undefined, mission.methodology_code);

  const divergences = useMemo(() => {
    if (budget?.top_divergences && budget.top_divergences.length > 0) {
      return budget.top_divergences;
    }
    return findings
      .filter(
        (f) =>
          !isExcludedEditorialFinding(f) &&
          !EXCLUDED_BUDGET_VARIANCE_STATUSES.has(String(f.status || '').trim().toLowerCase()),
      )
      .slice(0, 12)
      .map((f) => ({
        finding_id: String(f.id),
        entity_name: f.entity_name || f.jurisdiction || 'Public authority',
        title: f.title,
        pct_difference: extractNumericMetric(f.anomaly_metrics),
        monetary_exposure_inr_cr: f.monetary_exposure_inr ? f.monetary_exposure_inr / 1e7 : 0,
        status: String(f.status || 'peer_review'),
        severity: String(f.severity || 'medium'),
        fiscal_year: f.fiscal_year || '',
        rule_triggered: f.rule_triggered || '',
      }));
  }, [budget, findings]);

  const groups = budget?.groups ?? [];
  const verifiedCount = Math.max(0, safeNum(budget?.verified_count ?? mission.verified_findings_count, 0));
  const peerReviewCount = Math.max(0, safeNum(budget?.peer_review_count ?? mission.peer_review_count, 0));
  const clearedCount = Math.max(0, safeNum(budget?.cleared_count ?? mission.cleared_count, 0));
  const disputedCount = Math.max(0, safeNum(budget?.disputed_count, 0));
  const verifiedExposureCr =
    budget?.verified_exposure_inr_cr != null &&
    Number.isFinite(Number(budget.verified_exposure_inr_cr))
      ? Math.max(0, Number(budget.verified_exposure_inr_cr))
      : null;
  const reportedExposureCr =
    budget?.total_exposure_inr_cr != null && Number.isFinite(Number(budget.total_exposure_inr_cr))
      ? Math.max(0, Number(budget.total_exposure_inr_cr))
      : null;
  const auditedVolumeCr =
    reportedExposureCr == null
      ? Math.max(0, safeNum(mission.unique_coverage_inr_cr ?? mission.monetary_audited_inr_cr, 0))
      : 0;

  const hasPctValues = divergences.some(
    (d) => d.pct_difference !== null && d.pct_difference !== undefined && Number.isFinite(Number(d.pct_difference)),
  );
  const maxAbsPct = useMemo(() => {
    const vals = divergences
      .map((d) => (d.pct_difference !== null ? Math.abs(Number(d.pct_difference)) : 0))
      .filter((v) => Number.isFinite(v));
    return Math.max(thresholdPct + 5, ...vals);
  }, [divergences, thresholdPct]);

  const maxExposure = useMemo(() => {
    const vals = divergences
      .map((d) => safeNum(d.monetary_exposure_inr_cr, 0))
      .filter((v) => Number.isFinite(v) && v > 0);
    return Math.max(1, ...vals);
  }, [divergences]);

  const thresholdPosPct = Math.min(92, (thresholdPct / maxAbsPct) * 100);

  return (
    <section className="card card-pad pv-results" aria-label="Budget audit visual results">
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
          {verifiedExposureCr != null ? (
            <>
              {verifiedExposureCr > 0 ? (
                <span className="tag-mono">{formatInrCr(verifiedExposureCr)} verified</span>
              ) : null}
              {reportedExposureCr != null && reportedExposureCr > verifiedExposureCr ? (
                <span className="tag-mono">
                  {formatInrCr(reportedExposureCr)} reported exposure
                  {verifiedCount === 0 ? ' (0 verified)' : ' total'}
                </span>
              ) : null}
            </>
          ) : reportedExposureCr != null && reportedExposureCr > 0 ? (
            <span className="tag-mono">
              {verifiedCount === 0
                ? `${formatInrCr(reportedExposureCr)} reported exposure (0 verified)`
                : peerReviewCount > 0
                  ? `${formatInrCr(reportedExposureCr)} reported exposure (${verifiedCount.toLocaleString('en-IN')} verified)`
                  : `${formatInrCr(reportedExposureCr)} verified`}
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
              <span>
                <i className="pv-dot pv-dot--disputed" /> {FINDING_TAGS.disputed.label}
              </span>
            </div>
          </div>

          {divergences.length > 0 ? (
            <div className="pv-div-list" onMouseLeave={() => setHoveredDivIdx(null)}>
              {divergences.map((item, idx) => {
                const findingTag = getFindingTag(item.status);
                const barKind =
                  findingTag.tone === 'verified' || findingTag.tone === 'rti'
                    ? 'verified'
                    : findingTag.tone === 'disputed'
                      ? 'disputed'
                      : findingTag.tone === 'cleared' || findingTag.tone === 'neutral'
                        ? 'cleared'
                        : 'review';
                const rowHasPct =
                  item.pct_difference !== null &&
                  item.pct_difference !== undefined &&
                  Number.isFinite(Number(item.pct_difference));
                const safeExp = Math.max(0, safeNum(item.monetary_exposure_inr_cr, 0));
                const showPctBar = rowHasPct;
                const showExposureBar = !rowHasPct && safeExp > 0;
                const widthPct = showPctBar
                  ? Math.max(
                      4,
                      Math.min(100, (Math.abs(Number(item.pct_difference)) / maxAbsPct) * 100),
                    )
                  : showExposureBar
                    ? Math.max(4, Math.min(100, (safeExp / maxExposure) * 100))
                    : 0;
                const displayFy = item.fiscal_year ? plainFiscalYear(item.fiscal_year) : '';
                const isHovered = hoveredDivIdx === idx;
                const divTooltipId = `${tooltipBaseId}-div-${idx}`;

                const rowInner = (
                  <>
                    <span className="pv-div-label">
                      <span className="pv-div-entity">{item.entity_name}</span>
                      <span className="pv-div-meta">
                        {displayFy ? `FY ${displayFy}` : item.rule_triggered || findingTag.label}
                      </span>
                    </span>

                    <span className="pv-div-track" aria-hidden="true">
                      {showPctBar ? (
                        <span
                          className="pv-div-threshold"
                          style={{ left: `${thresholdPosPct}%` }}
                          title={`${thresholdPct}% variance threshold`}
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
                      <strong>
                        {rowHasPct
                          ? formatSignedPct(item.pct_difference)
                          : formatInrCr(safeExp)}
                      </strong>
                      {rowHasPct && safeExp > 0 ? (
                        <span className="pv-div-exposure">
                          {formatInrCr(safeExp)}
                        </span>
                      ) : null}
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
                          {displayFy ? <span>· FY {displayFy}</span> : null}
                        </div>
                        <div className="pv-tooltip-row tabular">
                          {rowHasPct ? (
                            <strong>Variance {formatSignedPct(item.pct_difference)}</strong>
                          ) : null}
                          {safeExp > 0 ? (
                            <span>{formatInrCr(safeExp)}</span>
                          ) : null}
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
                        aria-label={`${item.entity_name}: ${rowHasPct ? formatSignedPct(item.pct_difference) : formatInrCr(safeExp)}, ${findingTag.label}`}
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
              {hasPctValues ? (
                <div className="pv-axis-note">
                  {isM5
                    ? `Dashed vertical line marks the ${thresholdPct}% BE/RE variance review threshold (GFR 2017 Rule 62(3) also checks Q4 >33% and March >15% pacing). `
                    : `Dashed vertical line marks the ${thresholdPct}% review threshold. `}
                  Dashed bars are {FINDING_TAGS.in_review.label}; solid green bars are{' '}
                  {FINDING_TAGS.verified.label}.
                </div>
              ) : null}
            </div>
          ) : (
            <div className="pv-empty-box">
              {isM5
                ? 'No fiscal-pacing variances reported yet. As contributor agents check BE/RE/Actuals variances (>25%) and GFR 2017 Rule 62(3) Q4/March pacing norms, flagged variances appear here as clickable bars.'
                : 'No budget divergences reported yet. As contributor agents check police budget lines under MH 2055 & 4055, flagged variances appear here as clickable bars.'}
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
                        style={{ width: `${exactPct > 0 ? Math.max(exactPct, 2) : 0}%` }}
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
