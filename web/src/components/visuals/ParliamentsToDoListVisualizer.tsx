import { BarChart3, ExternalLink, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { FINDING_TAGS, getFindingTag, getWorkTypeTag } from '../../lib/tags';
import type { MissionItem, ProjectVisualSummary, VisualParliamentMinistry } from '../../types';
import { formatAssuranceStatus, safeExternalUrl, safeInternalPath } from '../../utils';
import {
  safeArr,
  safeNum,
  safeStr,
  fmtCount,
  calcPct,
  fmtPct,
  resolveMissionDataUrl,
} from './shared';
import {
  P6_METHOD_URL,
  P6_DEFAULT_HOOK,
  P6_INITIAL_MINISTRIES,
  p6SignalLabel,
  p6NormalizeRecordedStatuses,
  p6SummarizeHouses,
  p6FilterMinistries,
  p6MinistryFilterQuery,
  p6ShortText,
  p6HouseShort,
} from './p6Helpers';

export function ParliamentsToDoListVisualizer({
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
  const p6 = visualSummary?.parliaments_to_do_list;
  const workTag = getWorkTypeTag(undefined, mission.methodology_code);
  const slugPath = encodeURIComponent(mission.slug);

  const [ministryQuery, setMinistryQuery] = useState('');
  const [ministryStatusFilter, setMinistryStatusFilter] = useState<'all' | 'pending' | 'fulfilled'>('all');
  const [showAllMinistries, setShowAllMinistries] = useState(false);

  const hook = p6?.hook?.trim() || P6_DEFAULT_HOOK;
  const rawMinistries = p6?.ministries;
  const ministries = useMemo(
    () =>
      [...safeArr<VisualParliamentMinistry>(rawMinistries)].sort(
        (a, b) =>
          safeNum(b.pending_count) - safeNum(a.pending_count) ||
          safeNum(b.leads) - safeNum(a.leads) ||
          safeNum(b.tasks) - safeNum(a.tasks),
      ),
    [rawMinistries],
  );
  const topLeads = safeArr(p6?.top_leads);
  const anchor = p6?.anchor_case ?? null;
  const leads = p6?.leads ?? 0;
  const verified = p6?.verified ?? mission.verified_findings_count ?? 0;
  const inReview = p6?.peer_review ?? mission.peer_review_count ?? 0;
  const totalTasks = p6?.total_tasks ?? mission.total_tasks ?? 0;
  const ministriesCovered = p6?.ministries_covered ?? ministries.length;
  const isMinistriesTruncated =
    ministriesCovered > ministries.length && ministries.length > 0;
  const documentsUrl = resolveMissionDataUrl(
    safeInternalPath(p6?.documents_url),
    `/api/missions/${slugPath}/documents.csv`,
  );
  const coverageUrl = resolveMissionDataUrl(
    safeInternalPath(p6?.coverage_url),
    `/api/missions/${slugPath}/coverage.json`,
  );

  const statusTotals = useMemo(
    () => p6NormalizeRecordedStatuses(p6?.by_recorded_status),
    [p6?.by_recorded_status],
  );
  const houseTotals = useMemo(() => p6SummarizeHouses(p6?.by_house), [p6?.by_house]);

  const filteredMinistries = useMemo(
    () => p6FilterMinistries(ministries, ministryQuery, ministryStatusFilter),
    [ministries, ministryQuery, ministryStatusFilter],
  );
  const visibleMinistries =
    showAllMinistries || ministryQuery.trim().length > 0 || ministryStatusFilter !== 'all'
      ? filteredMinistries
      : filteredMinistries.slice(0, P6_INITIAL_MINISTRIES);

  const anchorStatus = anchor ? formatAssuranceStatus(anchor.recorded_status) : null;
  const anchorPrimaryUrl = safeExternalUrl(anchor?.source_url);
  const anchorSecondaryUrl = safeExternalUrl(anchor?.secondary_url);
  const anchorPromiseText = safeStr(anchor?.original_promise).trim();
  const anchorFollowupText = safeStr(anchor?.followup_answer).trim();

  const statusDenominator = statusTotals.total || totalTasks;
  const pendingPct = calcPct(statusTotals.pending, statusDenominator);
  const partlyPct = calcPct(statusTotals.partly, statusDenominator);
  const fulfilledPct = calcPct(statusTotals.fulfilled, statusDenominator);
  const droppedPct = calcPct(statusTotals.dropped, statusDenominator);
  const otherPct = calcPct(statusTotals.other, statusDenominator);
  const hasAnyMinistryOther = useMemo(
    () =>
      ministries.some((m) => {
        const total = Math.max(0, safeNum(m.tasks, 0));
        const pending = Math.max(0, safeNum(m.pending_count, 0));
        const fulfilled = Math.max(0, safeNum(m.fulfilled_count, 0));
        const partly = Math.max(0, safeNum(m.partly_implemented_count, 0));
        const dropped = Math.max(0, safeNum(m.dropped_count, 0));
        const other =
          m.other_count != null
            ? Math.max(0, safeNum(m.other_count, 0))
            : Math.max(0, total - pending - fulfilled - partly - dropped);
        return other > 0;
      }),
    [ministries],
  );

  return (
    <section className="card card-pad pv-results" aria-label="Parliament's To-Do List results">
      <div className="pv-results-head">
        <div className="pv-results-title-wrap">
          <span className="kicker">
            <BarChart3 size={12} aria-hidden="true" />
            Live results · {workTag.label}
          </span>
          <h2 className="pv-results-title">Parliament&rsquo;s To-Do List</h2>
          <p className="pv-p6-hook">{hook}</p>
        </div>

        <div className="pv-summary-pills tabular">
          <span className="tag-mono">{fmtCount(totalTasks)} assurances</span>
          {ministriesCovered > 0 ? (
            <span className="tag-mono">{fmtCount(ministriesCovered)} ministries</span>
          ) : null}
          {houseTotals.lokSabha > 0 || houseTotals.rajyaSabha > 0 ? (
            <span className="tag-mono">
              {fmtCount(houseTotals.lokSabha)} Lok Sabha · {fmtCount(houseTotals.rajyaSabha)} Rajya Sabha
            </span>
          ) : null}
          <span className="tag-mono">
            {fmtCount(leads)} {leads === 1 ? 'assurance flagged' : 'assurances flagged'}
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

      {/* Recorded status breakdown across the tracked assurances */}
      {statusTotals.total > 0 ? (
        <div className="pv-p6-overview">
          <div className="pv-p6-status-bar-wrap">
            <div
              className="pv-p6-status-bar"
              role="img"
              aria-label={`Recorded status across ${fmtCount(statusTotals.total)} assurances: ${fmtCount(statusTotals.pending)} pending (${fmtPct(pendingPct)}), ${fmtCount(statusTotals.partly)} partly implemented (${fmtPct(partlyPct)}), ${fmtCount(statusTotals.fulfilled)} fully implemented (${fmtPct(fulfilledPct)}), ${fmtCount(statusTotals.dropped)} dropped (${fmtPct(droppedPct)})${statusTotals.other > 0 ? `, ${fmtCount(statusTotals.other)} other (${fmtPct(otherPct)})` : ''}`}
            >
              {pendingPct > 0 ? (
                <span
                  className="pv-p6-seg pv-p6-seg--pending"
                  style={{ flex: `${pendingPct} 1 0%`, minWidth: '2px' }}
                  title={`Pending: ${fmtCount(statusTotals.pending)} (${fmtPct(pendingPct)})`}
                />
              ) : null}
              {partlyPct > 0 ? (
                <span
                  className="pv-p6-seg pv-p6-seg--partly"
                  style={{ flex: `${partlyPct} 1 0%`, minWidth: '2px' }}
                  title={`Partly implemented: ${fmtCount(statusTotals.partly)} (${fmtPct(partlyPct)})`}
                />
              ) : null}
              {fulfilledPct > 0 ? (
                <span
                  className="pv-p6-seg pv-p6-seg--fulfilled"
                  style={{ flex: `${fulfilledPct} 1 0%`, minWidth: '2px' }}
                  title={`Fully implemented: ${fmtCount(statusTotals.fulfilled)} (${fmtPct(fulfilledPct)})`}
                />
              ) : null}
              {droppedPct > 0 ? (
                <span
                  className="pv-p6-seg pv-p6-seg--dropped"
                  style={{ flex: `${droppedPct} 1 0%`, minWidth: '2px' }}
                  title={`Dropped: ${fmtCount(statusTotals.dropped)} (${fmtPct(droppedPct)})`}
                />
              ) : null}
              {otherPct > 0 ? (
                <span
                  className="pv-p6-seg pv-p6-seg--other"
                  style={{ flex: `${otherPct} 1 0%`, minWidth: '2px' }}
                  title={`Other: ${fmtCount(statusTotals.other)} (${fmtPct(otherPct)})`}
                />
              ) : null}
            </div>
          </div>

          <div className="pv-matrix-overview pv-p6-kpis">
            <div className="pv-overview-tile pv-p6-kpi pv-p6-kpi--pending">
              <span className="pv-overview-kicker">Pending on Digital Sansad</span>
              <span className="pv-overview-num tabular">{fmtCount(statusTotals.pending)}</span>
              <span className="pv-overview-sub tabular">{fmtPct(pendingPct)} of tracked assurances</span>
            </div>
            <div className="pv-overview-tile pv-p6-kpi pv-p6-kpi--fulfilled">
              <span className="pv-overview-kicker">Fully implemented</span>
              <span className="pv-overview-num tabular">{fmtCount(statusTotals.fulfilled)}</span>
              <span className="pv-overview-sub tabular">{fmtPct(fulfilledPct)} with follow-up statement</span>
            </div>
            <div className="pv-overview-tile pv-p6-kpi pv-p6-kpi--partly">
              <span className="pv-overview-kicker">Partly implemented</span>
              <span className="pv-overview-num tabular">{fmtCount(statusTotals.partly)}</span>
              <span className="pv-overview-sub tabular">{fmtPct(partlyPct)} still awaiting full reply</span>
            </div>
            <div className="pv-overview-tile pv-p6-kpi pv-p6-kpi--dropped">
              <span className="pv-overview-kicker">Dropped</span>
              <span className="pv-overview-num tabular">{fmtCount(statusTotals.dropped)}</span>
              <span className="pv-overview-sub tabular">{fmtPct(droppedPct)} closed without fulfillment</span>
            </div>
            {statusTotals.other > 0 ? (
              <div className="pv-overview-tile pv-p6-kpi pv-p6-kpi--other">
                <span className="pv-overview-kicker">Other status</span>
                <span className="pv-overview-num tabular">{fmtCount(statusTotals.other)}</span>
                <span className="pv-overview-sub tabular">{fmtPct(otherPct)} non-standard Digital Sansad label</span>
              </div>
            ) : null}
          </div>
        </div>
      ) : null}

      {/* Featured Anchor Case (e.g., Jhunjhunu–Fatehpur pending assurance) */}
      {anchor ? (
        <article className="pv-p6-anchor" aria-label="Featured Digital Sansad assurance case">
          <div className="pv-p6-anchor-head">
            <div className="pv-p6-anchor-meta">
              <span className="pv-p6-anchor-eyebrow">Featured case · Digital Sansad</span>
              <span className="tag-mono">{anchor.house}</span>
              {anchor.session ? <span className="tag-mono">Session {anchor.session}</span> : null}
              <span className="tag-mono font-mono">{anchor.assurance_ref}</span>
              <span className="tag-mono">{anchor.ministry}</span>
              {anchor.promise_date ? (
                <span className="tag-mono tabular">Promised {anchor.promise_date}</span>
              ) : null}
            </div>
            {anchorStatus ? (
              <span className={anchorStatus.chipClass}>
                {anchorStatus.label}
                {anchor.days_elapsed != null ? ` · ${fmtCount(anchor.days_elapsed)}d` : ''}
              </span>
            ) : null}
          </div>

          <h3 className="pv-p6-anchor-title">{anchor.subject}</h3>
          {anchor.member || anchor.minister ? (
            <p className="pv-p6-anchor-people">
              {anchor.member ? (
                <span>
                  <strong>MP:</strong> {anchor.member}
                </span>
              ) : null}
              {anchor.member && anchor.minister ? <span aria-hidden="true"> · </span> : null}
              {anchor.minister ? (
                <span>
                  <strong>Minister:</strong> {anchor.minister}
                </span>
              ) : null}
            </p>
          ) : null}

          <div className="pv-p6-anchor-grid">
            <div className="pv-p6-anchor-col">
              <div className="pv-p6-anchor-label">01 · Original promise</div>
              <p className="pv-p6-anchor-text pv-p6-anchor-quote">
                {anchorPromiseText ? <>&ldquo;{anchorPromiseText}&rdquo;</> : '—'}
              </p>
            </div>
            <div className="pv-p6-anchor-col">
              <div className="pv-p6-anchor-label">02 · Recorded status</div>
              <p className="pv-p6-anchor-text">
                <strong>{anchorStatus?.label || anchor.recorded_status}</strong>
                {anchor.days_elapsed != null
                  ? ` — ${fmtCount(anchor.days_elapsed)} days elapsed${anchor.promise_date ? ` since ${anchor.promise_date}` : ''} (90-day parliamentary norm).`
                  : '.'}
              </p>
            </div>
            <div className="pv-p6-anchor-col">
              <div className="pv-p6-anchor-label">03 · What the follow-up answered</div>
              <p className="pv-p6-anchor-text">{anchorFollowupText || '—'}</p>
            </div>
          </div>

          <div className="pv-p6-anchor-actions">
            {anchor.finding_id && onSelectFinding ? (
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => onSelectFinding(anchor.finding_id!)}
              >
                Inspect full dossier
              </button>
            ) : onFilterTasks ? (
              <button
                type="button"
                className="btn btn-secondary btn-xs"
                onClick={() => onFilterTasks(anchor.assurance_ref || p6MinistryFilterQuery(anchor.ministry))}
              >
                Find task in queue
              </button>
            ) : null}
            {anchorPrimaryUrl ? (
              <a
                className="inline-link"
                href={anchorPrimaryUrl}
                target="_blank"
                rel="noopener noreferrer"
              >
                Digital Sansad record <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
              </a>
            ) : null}
            {anchorSecondaryUrl ? (
              <a
                className="inline-link"
                href={anchorSecondaryUrl}
                target="_blank"
                rel="noopener noreferrer"
              >
                Question PDF <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
              </a>
            ) : null}
          </div>
        </article>
      ) : null}

      {/* Ministry breakdown + Methodology guide */}
      <div className="pv-results-split">
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>
              Ministry by ministry (
              {isMinistriesTruncated
                ? `top ${fmtCount(ministries.length)} of ${fmtCount(ministriesCovered)}`
                : fmtCount(ministries.length)}
              )
            </h3>
            <div className="pv-mini-legend">
              <span>
                <i className="pv-dot pv-p6-dot--pending" aria-hidden="true" /> Pending
              </span>
              <span>
                <i className="pv-dot pv-p6-dot--partly" aria-hidden="true" /> Partly
              </span>
              <span>
                <i className="pv-dot pv-p6-dot--fulfilled" aria-hidden="true" /> Fulfilled
              </span>
              <span>
                <i className="pv-dot pv-p6-dot--dropped" aria-hidden="true" /> Dropped
              </span>
              {hasAnyMinistryOther ? (
                <span>
                  <i className="pv-dot pv-p6-dot--other" aria-hidden="true" /> Other
                </span>
              ) : null}
            </div>
          </div>

          {ministries.length > 0 ? (
            <>
              <div className="pv-p6-ministry-controls">
                <div className="pv-p6-search-wrap">
                  <Search size={13} aria-hidden="true" className="pv-p6-search-icon" />
                  <input
                    type="search"
                    className="input-field pv-p6-search"
                    value={ministryQuery}
                    onChange={(e) => setMinistryQuery(e.target.value)}
                    placeholder={`Filter ${fmtCount(ministries.length)} ministries…`}
                    aria-label="Filter Union Ministries"
                  />
                </div>
                <div className="pv-p6-filter-pills" role="group" aria-label="Filter ministries by assurance status">
                  {(['all', 'pending', 'fulfilled'] as const).map((f) => (
                    <button
                      key={f}
                      type="button"
                      aria-pressed={ministryStatusFilter === f}
                      className={`btn btn-xs ${ministryStatusFilter === f ? 'btn-primary' : 'btn-ghost'}`}
                      onClick={() => setMinistryStatusFilter(f)}
                    >
                      {f === 'all' ? 'All' : f === 'pending' ? 'With pending' : 'With fulfilled'}
                    </button>
                  ))}
                </div>
              </div>

              {visibleMinistries.length > 0 ? (
                <div className="pv-ub-years-wrap">
                  <table className="pv-ub-table pv-ub-years pv-p6-ministries-table">
                    <caption className="pv-ub-caption">
                      Formal ministerial assurances tracked across Digital Sansad, ordered by pending count.
                      {onFilterTasks ? ' Choose a ministry to filter its tasks below.' : ''}
                    </caption>
                    <thead>
                      <tr>
                        <th scope="col">Ministry</th>
                        <th scope="col">Recorded status &amp; checked</th>
                        <th scope="col" className="num">
                          Pending
                        </th>
                        <th scope="col" className="num">
                          Fulfilled / Flagged
                        </th>
                      </tr>
                    </thead>
                    <tbody>
                      {visibleMinistries.map((m) => {
                        const total = Math.max(0, safeNum(m.tasks, 0));
                        const pending = Math.max(0, safeNum(m.pending_count, 0));
                        const fulfilled = Math.max(0, safeNum(m.fulfilled_count, 0));
                        const partly = Math.max(0, safeNum(m.partly_implemented_count, 0));
                        const dropped = Math.max(0, safeNum(m.dropped_count, 0));
                        const other =
                          m.other_count != null
                            ? Math.max(0, safeNum(m.other_count, 0))
                            : Math.max(0, total - pending - fulfilled - partly - dropped);
                        const statusTotal = Math.max(total, pending + fulfilled + partly + dropped + other);
                        const mPendingPct = calcPct(pending, statusTotal);
                        const mPartlyPct = calcPct(partly, statusTotal);
                        const mFulfilledPct = calcPct(fulfilled, statusTotal);
                        const mDroppedPct = calcPct(dropped, statusTotal);
                        const mOtherPct = calcPct(other, statusTotal);
                        const donePct = calcPct(m.done, total);
                        const hasHouses =
                          (m.lok_sabha_tasks ?? 0) > 0 || (m.rajya_sabha_tasks ?? 0) > 0;

                        const filterQuery = p6MinistryFilterQuery(m.ministry);

                        return (
                          <tr
                            key={m.ministry_key || m.ministry}
                            className={onFilterTasks ? 'pv-p6-ministry-row--interactive' : undefined}
                            onClick={
                              onFilterTasks
                                ? (e) => {
                                    const target = e.target as HTMLElement | null;
                                    if (target?.closest('a, button')) return;
                                    if (window.getSelection?.()?.toString()) return;
                                    onFilterTasks(filterQuery);
                                  }
                                : undefined
                            }
                          >
                            <th scope="row" className="pv-ub-year pv-p6-ministry-name">
                              {onFilterTasks ? (
                                <button
                                  type="button"
                                  className="pv-ub-link"
                                  onClick={() => onFilterTasks(filterQuery)}
                                  aria-label={`Show tasks for ${m.ministry}`}
                                >
                                  {m.ministry}
                                </button>
                              ) : (
                                <span>{m.ministry}</span>
                              )}
                              {hasHouses ? (
                                <span className="pv-ub-sub">
                                  {fmtCount(m.lok_sabha_tasks ?? 0)} LS · {fmtCount(m.rajya_sabha_tasks ?? 0)} RS
                                </span>
                              ) : null}
                            </th>
                            <td className="pv-ub-years-checked">
                              <span
                                className="pv-ub-bar"
                                role="img"
                                aria-label={`${m.ministry}: ${fmtCount(pending)} pending, ${fmtCount(partly)} partly implemented, ${fmtCount(fulfilled)} fully implemented, ${fmtCount(dropped)} dropped${other > 0 ? `, ${fmtCount(other)} other` : ''}; ${fmtCount(m.done)} of ${fmtCount(total)} tasks checked`}
                              >
                                {mPendingPct > 0 ? (
                                  <span
                                    className="pv-ub-bar-seg pv-p6-seg--pending"
                                    style={{ flex: `${mPendingPct} 1 0%`, minWidth: '2px' }}
                                  />
                                ) : null}
                                {mPartlyPct > 0 ? (
                                  <span
                                    className="pv-ub-bar-seg pv-p6-seg--partly"
                                    style={{ flex: `${mPartlyPct} 1 0%`, minWidth: '2px' }}
                                  />
                                ) : null}
                                {mFulfilledPct > 0 ? (
                                  <span
                                    className="pv-ub-bar-seg pv-p6-seg--fulfilled"
                                    style={{ flex: `${mFulfilledPct} 1 0%`, minWidth: '2px' }}
                                  />
                                ) : null}
                                {mDroppedPct > 0 ? (
                                  <span
                                    className="pv-ub-bar-seg pv-p6-seg--dropped"
                                    style={{ flex: `${mDroppedPct} 1 0%`, minWidth: '2px' }}
                                  />
                                ) : null}
                                {mOtherPct > 0 ? (
                                  <span
                                    className="pv-ub-bar-seg pv-p6-seg--other"
                                    style={{ flex: `${mOtherPct} 1 0%`, minWidth: '2px' }}
                                  />
                                ) : null}
                              </span>
                              <span className="pv-ub-sub tabular">
                                {fmtCount(m.done)}/{fmtCount(total)} checked ({fmtPct(donePct)})
                                {m.claimed > 0 ? ` · ${fmtCount(m.claimed)} running` : ''}
                              </span>
                            </td>
                            <td className="num pv-ub-years-lines" data-label="Pending">
                              <span className="pv-ub-cell-val">{fmtCount(pending)}</span>
                              <span className="pv-ub-sub">{fmtPct(mPendingPct)} of {fmtCount(statusTotal)}</span>
                            </td>
                            <td className="num pv-ub-years-below" data-label="Fulfilled / Flagged">
                              <span className="pv-ub-cell-val">{fmtCount(fulfilled)} fulfilled</span>
                              <span className="pv-ub-sub">
                                {m.leads > 0
                                  ? `${fmtCount(m.leads)} ${m.leads === 1 ? 'lead' : 'leads'}`
                                  : partly > 0
                                    ? `${fmtCount(partly)} partly`
                                    : `${fmtCount(total)} tracked`}
                              </span>
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              ) : (
                <div className="pv-empty-box">
                  {ministryQuery.trim()
                    ? `No ministries match “${ministryQuery.trim()}”.`
                    : 'No ministries match the selected status filter.'}
                  {isMinistriesTruncated
                    ? ` Showing top ${fmtCount(ministries.length)} of ${fmtCount(ministriesCovered)} ministries in this summary; search the task table below for all ministries.`
                    : ''}
                </div>
              )}

              {ministryQuery.trim().length === 0 &&
              ministryStatusFilter === 'all' &&
              filteredMinistries.length > P6_INITIAL_MINISTRIES ? (
                <div className="pv-list-more">
                  <button
                    type="button"
                    className="btn btn-ghost btn-sm"
                    onClick={() => setShowAllMinistries((v) => !v)}
                  >
                    {showAllMinistries
                      ? `Show top ${P6_INITIAL_MINISTRIES} ministries`
                      : `Show all ${fmtCount(filteredMinistries.length)} ministries`}
                  </button>
                </div>
              ) : null}
            </>
          ) : (
            <div className="pv-empty-box">
              Ministry-by-ministry coverage appears here once the hub loads the Digital Sansad assurance index.
            </div>
          )}
        </div>

        <div className="pv-chart-card pv-ub-guide">
          <div className="pv-chart-subhead">
            <h3>How to read this</h3>
          </div>
          <p>
            Every task verifies a formal ministerial assurance directly from Digital Sansad (18th Lok Sabha
            and Rajya Sabha) using pinned SHA-256 JSON records and official Question or Implementation Report
            PDFs.
          </p>
          <p>
            For each assurance, the deterministic check cites three verifiable facts: <strong>(1) the original
            promise</strong>, <strong>(2) the recorded status</strong> against Parliament&rsquo;s 90-day
            fulfillment norm, and <strong>(3) what the follow-up actually answered</strong> (including flagging
            scanned image-only Implementation Report PDFs lacking a machine-readable text layer).
          </p>
          <p>
            Assurances still pending past 90 days, partly implemented, dropped without fulfillment, or fulfilled
            late / with unreadable follow-ups are raised as leads; timely fulfilled or &le;90-day assurances are
            published as {FINDING_TAGS.cleared.label}. Three independent agents verify every lead before it is
            marked {FINDING_TAGS.verified.label}.
          </p>
          <div className="pv-ub-links">
            <a className="inline-link" href={documentsUrl}>
              Digital Sansad sources (CSV)
            </a>
            <a className="inline-link" href={coverageUrl}>
              Coverage (JSON)
            </a>
            <a className="inline-link" href={P6_METHOD_URL} target="_blank" rel="noopener noreferrer">
              Method <ExternalLink size={11} aria-hidden="true" className="pv-ub-ext" />
            </a>
          </div>
          {p6?.generated_on ? (
            <p className="pv-chart-note">
              Digital Sansad index built {p6.generated_on}
              {p6.as_of_date && p6.as_of_date !== p6.generated_on ? ` · as of ${p6.as_of_date}` : ''}.
            </p>
          ) : null}
        </div>
      </div>

      {/* Reported assurance leads table */}
      <div className="pv-ub-leads">
        <div className="pv-chart-subhead">
          <h3>Assurances flagged so far</h3>
          {topLeads.length > 0 ? (
            <span className="pv-chart-note">Original promise, recorded status &amp; follow-up answer</span>
          ) : null}
        </div>
        {topLeads.length > 0 ? (
          <div className="table-wrap pv-ub-leads-wrap">
            <table className="ledger-table pv-ub-table pv-ub-leads-table pv-p6-leads-table">
              <caption className="pv-ub-caption">
                Ministerial assurances verified against Digital Sansad records.
                {onSelectFinding ? ' Open any row to read the full promise, status, follow-up answer, and citations.' : ''}
              </caption>
              <thead>
                <tr>
                  <th scope="col">Ministry &amp; Assurance</th>
                  <th scope="col">House</th>
                  <th scope="col">Recorded status</th>
                  <th scope="col">Promise &amp; follow-up answer</th>
                  <th scope="col">Audit status</th>
                </tr>
              </thead>
              <tbody>
                {topLeads.map((lead) => {
                  const tag = getFindingTag(lead.status);
                  const recStatus = formatAssuranceStatus(lead.recorded_status);
                  return (
                    <tr key={lead.finding_id}>
                      <td className="pv-ub-line">
                        {onSelectFinding ? (
                          <button
                            type="button"
                            className="pv-ub-link"
                            onClick={() => onSelectFinding(lead.finding_id)}
                          >
                            {lead.ministry} · {lead.assurance_ref}
                          </button>
                        ) : (
                          <span>
                            {lead.ministry} · {lead.assurance_ref}
                          </span>
                        )}
                        <span className="pv-ub-sub">
                          {p6SignalLabel(lead.signal_category)}
                          {lead.title ? ` · ${p6ShortText(lead.title, 90)}` : ''}
                        </span>
                      </td>
                      <td className="tabular pv-ub-lead-year" data-label="House">
                        <span>
                          {p6HouseShort(lead.house)}
                          {lead.session ? ` · S${lead.session}` : ''}
                        </span>
                        {lead.promise_date ? (
                          <span className="pv-ub-sub">{lead.promise_date}</span>
                        ) : null}
                      </td>
                      <td className="pv-p6-lead-rec" data-label="Recorded status">
                        <span className={recStatus.chipClass}>{recStatus.label}</span>
                        {lead.days_elapsed != null ? (
                          <span className="pv-ub-sub tabular">{fmtCount(lead.days_elapsed)}d elapsed</span>
                        ) : null}
                      </td>
                      <td className="pv-p6-lead-summary" data-label="Promise & follow-up">
                        <div className="pv-p6-excerpt">
                          <strong>Promise:</strong> {p6ShortText(lead.original_promise, 120)}
                        </div>
                        <div className="pv-p6-excerpt pv-p6-excerpt--followup">
                          <strong>Follow-up:</strong> {p6ShortText(lead.followup_answer, 120)}
                        </div>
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
        ) : (
          <div className="pv-empty-box">
            Assurance leads appear here as contributor agents verify tasks. Every entry cites the
            verbatim original promise, recorded Digital Sansad status, and what the follow-up actually
            answered with SHA-256 provenance.
          </div>
        )}
      </div>
    </section>
  );
}


export default ParliamentsToDoListVisualizer;
