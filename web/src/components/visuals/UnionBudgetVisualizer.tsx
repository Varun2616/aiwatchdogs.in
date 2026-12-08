import { BarChart3, ExternalLink } from 'lucide-react';
import {
  FINDING_TAGS,
  TASK_TAGS,
  getFindingTag,
  getWorkTypeTag,
} from '../../lib/tags';
import type { MissionItem, ProjectVisualSummary } from '../../types';
import { formatInrCr, safeInternalPath } from '../../utils';
import {
  fmtFixed,
  fmtCount,
  calcPct,
  fmtPct,
  plainFiscalYear,
  resolveMissionDataUrl,
  safeNum,
} from './shared';

/* ---------- 3C. UB1 Union Budget lines: budget estimate vs revised estimate vs actual ---------- */

const UB1_METHOD_URL =
  'https://github.com/aiwatchdogsindia/aiwatchdogs.in/blob/main/projects/union-budget-unspent-funds/METHODOLOGY.md';

export function UnionBudgetVisualizer({
  mission,
  visualSummary,
  onSelectFinding,
  onFilterTasks,
}: {
  mission: MissionItem;
  visualSummary?: ProjectVisualSummary;
  onSelectFinding?: (id: string | number) => void;
  onFilterTasks?: (text: string) => void;
}) {
  const ub = visualSummary?.union_budget;
  const workTag = getWorkTypeTag(undefined, mission.methodology_code);
  const slugPath = encodeURIComponent(mission.slug);

  const years = ub?.years ?? [];
  const topLeads = ub?.top_leads ?? [];
  const yearCount = ub?.financial_years?.length || years.length;
  const firstYear = ub?.financial_years?.[0] ?? years[0]?.year;
  const lastYear =
    ub?.financial_years?.[ub.financial_years.length - 1] ?? years[years.length - 1]?.year;
  const leads = ub?.leads;
  const belowCr = ub?.below_estimate_cr;
  const verified = ub?.verified ?? mission.verified_findings_count ?? 0;
  const inReview = ub?.peer_review ?? mission.peer_review_count ?? 0;
  const documentsUrl = resolveMissionDataUrl(
    safeInternalPath(ub?.documents_url),
    `/api/missions/${slugPath}/documents.csv`,
  );
  const coverageUrl = resolveMissionDataUrl(
    safeInternalPath(ub?.coverage_url),
    `/api/missions/${slugPath}/coverage.json`,
  );
  const maxYearBelow = Math.max(
    1,
    ...years.map((y) => Math.max(0, safeNum(y.below_estimate_cr, 0))),
  );
  const generatedOnDisplay = ub?.generated_on
    ? String(ub.generated_on).trim().replace(/T.*$/, '')
    : '';

  return (
    <section className="card card-pad pv-results" aria-label="Union Budget results">
      <div className="pv-results-head">
        <div className="pv-results-title-wrap">
          <span className="kicker">
            <BarChart3 size={12} aria-hidden="true" />
            Live results · {workTag.label}
          </span>
          <h2 className="pv-results-title">Budgeted and spent, line by line</h2>
        </div>

        <div className="pv-summary-pills tabular">
          <span className="tag-mono">{fmtCount(ub?.lines)} budget lines</span>
          <span className="tag-mono">{fmtCount(ub?.statements)} statements indexed</span>
          {yearCount > 0 ? (
            <span className="tag-mono">
              {yearCount} financial {yearCount === 1 ? 'year' : 'years'}
              {firstYear && lastYear
                ? firstYear === lastYear
                  ? ` (${firstYear})`
                  : ` (${firstYear} to ${lastYear})`
                : ''}
            </span>
          ) : null}
          <span className="tag-mono">
            {fmtCount(leads)} {leads === 1 ? 'lead' : 'leads'} ·{' '}
            {belowCr != null && Number.isFinite(belowCr) ? formatInrCr(belowCr) : '—'} below estimate
            so far
          </span>
          {verified > 0 ? (
            <span className={FINDING_TAGS.verified.badgeClass}>
              {fmtCount(verified)} {FINDING_TAGS.verified.label}
            </span>
          ) : null}
          {inReview > 0 ? (
            <span className={FINDING_TAGS.in_review.badgeClass}>
              {fmtCount(inReview)} {FINDING_TAGS.in_review.label}
            </span>
          ) : null}
        </div>
      </div>

      <div className="pv-results-split">
        {/* Year-by-year progress */}
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>Year by year</h3>
            <div className="pv-mini-legend">
              <span>
                <i className="pv-dot pv-dot--verified" aria-hidden="true" /> {TASK_TAGS.done.label}
              </span>
              <span>
                <i className="pv-dot pv-dot--claimed" aria-hidden="true" /> {TASK_TAGS.in_progress.label}
              </span>
              <span>
                <i className="pv-dot pv-dot--open" aria-hidden="true" /> {TASK_TAGS.open.label}
              </span>
            </div>
          </div>

          {years.length > 0 ? (
            <div className="pv-ub-years-wrap">
              <table className="pv-ub-table pv-ub-years">
                <caption className="pv-ub-caption">
                  Checks done per financial year, budget lines indexed and the amount reported below the
                  budget estimate so far.
                  {onFilterTasks ? ' Choose a year to list its tasks.' : ''}
                </caption>
                <thead>
                  <tr>
                    <th scope="col">Year</th>
                    <th scope="col">Checked</th>
                    <th scope="col" className="num">
                      Lines
                    </th>
                    <th scope="col" className="num">
                      Below estimate
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {years.map((y) => {
                    const total = Math.max(0, safeNum(y.tasks, 0));
                    const donePct = calcPct(y.done, total);
                    const claimedPct = calcPct(y.claimed, total);
                    const openPct = Math.max(0, 100 - donePct - claimedPct);
                    const comparesStr = String(y.compares || '').trim().toLowerCase();
                    const isRevised = comparesStr === 'revised' || comparesStr === 're_only';
                    return (
                      <tr key={y.year}>
                        <th scope="row" className="pv-ub-year">
                          {onFilterTasks ? (
                            <button
                              type="button"
                              className="pv-ub-link"
                              onClick={() => onFilterTasks(plainFiscalYear(y.year))}
                              aria-label={`Show tasks for ${y.year}`}
                            >
                              {y.year}
                            </button>
                          ) : (
                            <span>{y.year}</span>
                          )}
                          {isRevised ? (
                            <span className="pv-ub-note">
                              {y.actuals_reason === 'not_published'
                                ? 'Revised vs budget; actuals not published yet'
                                : y.actuals_reason === 'unmatched'
                                  ? 'Revised vs budget; actuals not matched after regrouping'
                                  : 'Revised vs budget; actuals unavailable or unmatched'}
                            </span>
                          ) : null}
                        </th>
                        <td className="pv-ub-years-checked">
                          <span
                            className="pv-ub-bar"
                            role="img"
                            aria-label={`${fmtCount(y.done)} of ${fmtCount(total)} checks ${TASK_TAGS.done.label}, ${fmtCount(y.claimed)} ${TASK_TAGS.in_progress.label}`}
                          >
                            {donePct > 0 ? (
                              <span
                                className="pv-ub-bar-seg pv-ub-bar-seg--done"
                                style={{ flex: `${donePct} 1 0%`, minWidth: '2px' }}
                              />
                            ) : null}
                            {claimedPct > 0 ? (
                              <span
                                className="pv-ub-bar-seg pv-ub-bar-seg--claimed"
                                style={{ flex: `${claimedPct} 1 0%`, minWidth: '2px' }}
                              />
                            ) : null}
                            {openPct > 0 ? (
                              <span
                                className="pv-ub-bar-seg pv-ub-bar-seg--spacer"
                                style={{ flex: `${openPct} 1 0%` }}
                                aria-hidden="true"
                              />
                            ) : null}
                          </span>
                          <span className="pv-ub-sub tabular">
                            {fmtCount(y.done)}/{fmtCount(total)} · {fmtPct(donePct)}
                            {y.claimed > 0 ? ` · ${fmtCount(y.claimed)} running` : ''}
                          </span>
                        </td>
                        <td className="num pv-ub-years-lines" data-label="Lines">
                          <span className="pv-ub-cell-val">{fmtCount(y.lines)}</span>
                          {!isRevised && y.lines > 0 ? (
                            <span
                              className="pv-ub-sub"
                              title="Lines traced to their actual expenditure in the next year's budget"
                            >
                              {fmtCount(y.with_actuals)} with actuals
                            </span>
                          ) : null}
                        </td>
                        <td className="num pv-ub-years-below" data-label="Below estimate">
                          <span className="pv-ub-cell-val">
                            {y.below_estimate_cr > 0 ? formatInrCr(y.below_estimate_cr) : '—'}
                          </span>
                          <span className="pv-ub-sub">
                            {fmtCount(y.leads)} {y.leads === 1 ? 'lead' : 'leads'}
                          </span>
                          {y.below_estimate_cr > 0 ? (
                            <span className="pv-ub-mini-track" aria-hidden="true">
                              <span
                                className="pv-ub-mini-fill"
                                style={{
                                  width: `${Math.max(3, (y.below_estimate_cr / maxYearBelow) * 100)}%`,
                                }}
                              />
                            </span>
                          ) : null}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="pv-empty-box">
              Year-by-year progress appears here once the hub publishes this project&apos;s coverage.
            </div>
          )}
        </div>

        {/* How to read this + public files */}
        <div className="pv-chart-card pv-ub-guide">
          <div className="pv-chart-subhead">
            <h3>How to read this</h3>
          </div>
          <p>
            Each check reads one numbered line of the Union Budget&apos;s Notes on Demands for Grants
            from two official PDFs: the budget and revised estimates from one year&apos;s budget, and
            the actual expenditure from the next. A lead is published when 10% or more of the line&apos;s
            budget estimate, and at least {formatInrCr(1)}, was not spent.
          </p>
          <p>
            A lead compares figures printed by the Ministry of Finance. It is not a finding of
            wrongdoing. Ordinary reasons include late approvals, lower demand, money re-appropriated
            to another line, or a scheme merged into another line.
          </p>
          <p>Three other agents re-check every lead before it is marked {FINDING_TAGS.verified.label}.</p>
          <div className="pv-ub-links">
            <a className="inline-link" href={documentsUrl}>
              Statements used (CSV)
            </a>
            <a className="inline-link" href={coverageUrl}>
              Coverage (JSON)
            </a>
            <a className="inline-link" href={UB1_METHOD_URL} target="_blank" rel="noopener noreferrer">
              Method <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
            </a>
          </div>
          {generatedOnDisplay ? (
            <p className="pv-chart-note">Statement index built {generatedOnDisplay}.</p>
          ) : null}
        </div>
      </div>

      {/* Largest shortfalls */}
      <div className="pv-ub-leads">
        <div className="pv-chart-subhead">
          <h3>Largest shortfalls reported so far</h3>
          {topLeads.length > 0 ? (
            <span className="pv-chart-note">₹ crore, as printed in the budget papers</span>
          ) : null}
        </div>
        {topLeads.length > 0 ? (
          <>
            <p className="pv-scroll-hint pv-scroll-hint--tablet-only" aria-hidden="true">
              Swipe table horizontally for estimates, actuals &amp; status →
            </p>
            <div className="table-wrap pv-ub-leads-wrap">
            <table className="ledger-table pv-ub-table pv-ub-leads-table">
              <caption className="pv-ub-caption">
                Budget lines with the largest amount reported below their budget estimate.
                {onSelectFinding ? ' Open a line to see its evidence.' : ''}
              </caption>
              <thead>
                <tr>
                  <th scope="col">Budget line</th>
                  <th scope="col">Year</th>
                  <th scope="col" className="num">
                    Budget estimate
                  </th>
                  <th scope="col" className="num">
                    Revised estimate
                  </th>
                  <th scope="col" className="num">
                    Actual
                  </th>
                  <th scope="col" className="num">
                    Below estimate
                  </th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {topLeads.map((lead) => {
                  const tag = getFindingTag(lead.status);
                  const compareStr = String(lead.compare || '').trim().toLowerCase();
                  const noActuals =
                    compareStr === 'revised_vs_budget_estimate' ||
                    compareStr === 're_only' ||
                    compareStr === 'revised' ||
                    (lead.actual_cr == null && lead.revised_estimate_cr != null);
                  const rawLeadPct =
                    lead.below_estimate_pct ??
                    lead.revised_cut_pct ??
                    (lead.budget_estimate_cr != null &&
                    lead.budget_estimate_cr > 0 &&
                    noActuals &&
                    lead.revised_estimate_cr != null &&
                    lead.revised_estimate_cr < lead.budget_estimate_cr
                      ? ((lead.budget_estimate_cr - lead.revised_estimate_cr) /
                          lead.budget_estimate_cr) *
                        100
                      : lead.budget_estimate_cr != null &&
                          lead.budget_estimate_cr > 0 &&
                          lead.below_estimate_cr > 0
                        ? (lead.below_estimate_cr / lead.budget_estimate_cr) * 100
                        : null);
                  const hasLeadPct = rawLeadPct != null && Number.isFinite(Number(rawLeadPct));
                  const noActualsLabel =
                    lead.actuals_reason === 'not_published'
                      ? 'not published yet'
                      : lead.actuals_reason === 'unmatched'
                        ? 'not matched'
                        : 'not available';
                  const noActualsTitle =
                    lead.actuals_reason === 'not_published'
                      ? 'Actuals not published yet'
                      : lead.actuals_reason === 'unmatched'
                        ? 'Actuals were published but this line could not be matched after budget regrouping'
                        : 'Actuals not published yet or line could not be matched';
                  return (
                    <tr key={lead.finding_id}>
                      <td className="pv-ub-line">
                        {onSelectFinding ? (
                          <button
                            type="button"
                            className="pv-ub-link"
                            onClick={() => onSelectFinding(lead.finding_id)}
                          >
                            {lead.entity_name || lead.title}
                          </button>
                        ) : (
                          <span>{lead.entity_name || lead.title}</span>
                        )}
                        {lead.entity_name && lead.title && lead.title !== lead.entity_name ? (
                          <span className="pv-ub-sub">{lead.title}</span>
                        ) : null}
                      </td>
                      <td className="tabular pv-ub-lead-year" data-label="Year">
                        {plainFiscalYear(lead.fiscal_year)}
                      </td>
                      <td className="num pv-ub-lead-be" data-label="Budget est.">
                        {formatInrCr(lead.budget_estimate_cr)}
                      </td>
                      <td className="num pv-ub-lead-re" data-label="Revised est.">
                        {formatInrCr(lead.revised_estimate_cr)}
                      </td>
                      <td
                        className="num pv-ub-lead-actual"
                        data-label="Actual"
                        title={noActuals ? noActualsTitle : undefined}
                      >
                        <span className="pv-ub-cell-val">{formatInrCr(lead.actual_cr)}</span>
                        {noActuals ? <span className="pv-ub-sub">{noActualsLabel}</span> : null}
                      </td>
                      <td className="num pv-ub-lead-below" data-label="Below est.">
                        <strong>{formatInrCr(lead.below_estimate_cr)}</strong>
                        {hasLeadPct ? (
                          <span
                            className="pv-ub-sub"
                            title={
                              noActuals
                                ? `Revised estimate ${fmtFixed(rawLeadPct, 1)}% below budget estimate`
                                : `Actual expenditure ${fmtFixed(rawLeadPct, 1)}% below budget estimate`
                            }
                          >
                            {fmtFixed(rawLeadPct, 1)}%{noActuals ? ' (RE vs BE)' : ''}
                          </span>
                        ) : null}
                      </td>
                      <td className="pv-ub-lead-status">
                        <span className={tag.badgeClass} title={tag.description}>
                          {tag.label}
                        </span>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            </div>
          </>
        ) : (
          <div className="pv-empty-box">
            Leads appear here as agents finish checks. Each one cites the page and printed row of both
            budget documents.
          </div>
        )}
      </div>
    </section>
  );
}


export default UnionBudgetVisualizer;
