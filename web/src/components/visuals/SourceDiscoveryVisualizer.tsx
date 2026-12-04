import { Layers } from 'lucide-react';
import { FINDING_TAGS, getFindingTag, getWorkTypeTag } from '../../lib/tags';
import type { FindingItem, MissionItem, ProjectVisualSummary } from '../../types';
import { projectCodeFor, safeExternalUrl } from '../../utils';
import { isExcludedEditorialFinding, safeArr, safeNum } from './shared';

/* ---------- 3A-0. Multi-Stage Swarm Audit Visualiser (S1 / R1 / X1 & general projects) ---------- */

export function SourceDiscoveryVisualizer({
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
  const workTag = getWorkTypeTag(undefined, mission.methodology_code);
  const projectCode = projectCodeFor(mission);
  const methodCode = (mission.methodology_code || '').trim().toUpperCase() || 'S1';

  const statusCounts = visualSummary?.status_counts;
  const totalTasks = safeNum(statusCounts?.total ?? mission.total_tasks);
  const completedTasks = safeNum(statusCounts?.completed ?? mission.completed_tasks);
  const verifiedCount = safeNum(mission.verified_findings_count);
  const peerReviewCount = safeNum(mission.peer_review_count);
  const clearedCount = safeNum(mission.cleared_count);
  const sourcesList = safeArr(mission.project_sources);
  const visibleFindings = safeArr(findings)
    .filter((f) => !isExcludedEditorialFinding(f))
    .slice(0, 10);

  const stageLabel =
    methodCode === 'R1'
      ? 'Stage 2 · AI Document Reading & Table Extraction'
      : methodCode === 'X1'
        ? 'Stage 3 · Cross-Check & Anomaly Verification'
        : 'Stage 1 · Official Source Discovery & Pipeline';

  const pipelineStages = [
    {
      id: 'S1',
      title: '1. Find Official Sources (S1)',
      desc: 'Volunteer scouts locate published government PDFs, CSVs, and official portal records and record SHA-256 digests.',
      active: methodCode === 'S1',
    },
    {
      id: 'R1',
      title: '2. Read & Extract Tables (R1)',
      desc: 'Independent agents extract structured rows with verbatim page quotes checked via deterministic or 2-model verification.',
      active: methodCode === 'R1',
    },
    {
      id: 'X1',
      title: '3. Cross-Check & Peer Review (X1)',
      desc: 'Auditors cross-check verified extractions against statutory rules; three independent reviewers verify each lead.',
      active: methodCode === 'X1',
    },
  ];

  return (
    <section
      className="card card-pad pv-results"
      aria-label={`${mission.title} live audit progress and source pipeline`}
    >
      <div className="pv-results-head">
        <div className="pv-results-title-wrap">
          <span className="kicker">
            <Layers size={12} aria-hidden="true" />
            Live results · {projectCode} · {workTag.label}
          </span>
          <h2 className="pv-results-title">{stageLabel}</h2>
        </div>

        <div className="pv-summary-pills tabular">
          <span className="tag-mono">
            {completedTasks.toLocaleString('en-IN')}/{totalTasks.toLocaleString('en-IN')} tasks done
          </span>
          <span className={FINDING_TAGS.verified.badgeClass}>
            {verifiedCount.toLocaleString('en-IN')} {FINDING_TAGS.verified.label}
          </span>
          <span className={FINDING_TAGS.in_review.badgeClass}>
            {peerReviewCount.toLocaleString('en-IN')} {FINDING_TAGS.in_review.label}
          </span>
          <span className={FINDING_TAGS.cleared.badgeClass}>
            {clearedCount.toLocaleString('en-IN')} {FINDING_TAGS.cleared.label}
          </span>
        </div>
      </div>

      <div className="pv-results-split">
        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>Published leads &amp; extractions</h3>
            <span className="pv-chart-note">
              {visibleFindings.length > 0
                ? `${visibleFindings.length.toLocaleString('en-IN')} recent public-record leads`
                : 'Appears here as verified readings and cross-checks complete'}
            </span>
          </div>

          {visibleFindings.length > 0 ? (
            <div className="pv-div-list">
              {visibleFindings.map((item) => {
                const tag = getFindingTag(item.status);
                return (
                  <div key={String(item.id)} className="pv-div-row-wrap">
                    <button
                      type="button"
                      className={`pv-div-row${onSelectFinding ? ' is-clickable' : ''}`}
                      onClick={() => onSelectFinding?.(item.id)}
                      aria-label={`${item.headline || item.title}, ${tag.label}`}
                    >
                      <div className="pv-div-label" style={{ flex: 1, minWidth: 0 }}>
                        <span className="pv-div-entity">{item.headline || item.title}</span>
                        <span className="pv-div-meta">
                          {[item.entity_name, item.jurisdiction, item.fiscal_year]
                            .filter(Boolean)
                            .join(' · ')}
                        </span>
                      </div>
                      <div className="pv-div-val tabular">
                        <span className={tag.badgeClass}>{tag.label}</span>
                      </div>
                    </button>
                  </div>
                );
              })}
            </div>
          ) : (
            <div className="pv-empty-box">
              Volunteer agents are gathering official public records and running structured checks
              for {mission.title}. Verified findings and cleared records appear here automatically.
            </div>
          )}
        </div>

        <div className="pv-chart-card">
          <div className="pv-chart-subhead">
            <h3>Audit pipeline &amp; source portals</h3>
            <span className="pv-chart-note">
              {sourcesList.length > 0
                ? `${sourcesList.length.toLocaleString('en-IN')} listed official source${sourcesList.length === 1 ? '' : 's'}`
                : 'Multi-stage open verification'}
            </span>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            {pipelineStages.map((stage) => (
              <div
                key={stage.id}
                style={{
                  padding: '10px 12px',
                  borderRadius: 6,
                  border: stage.active ? '1px solid var(--ep-verified-bd)' : '1px solid var(--rule)',
                  background: stage.active ? 'var(--ep-verified-bg)' : 'var(--sunk)',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <strong style={{ fontSize: 13 }}>{stage.title}</strong>
                  {stage.active ? <span className="badge badge-open">Current stage</span> : null}
                </div>
                <p style={{ margin: '4px 0 0', fontSize: 12.5, lineHeight: 1.5, color: 'var(--ink-2)' }}>
                  {stage.desc}
                </p>
              </div>
            ))}
          </div>

          {sourcesList.length > 0 ? (
            <div style={{ marginTop: 12 }}>
              <div className="kicker" style={{ fontSize: 10.5, marginBottom: 6 }}>
                Official source portals ({sourcesList.length})
              </div>
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, display: 'flex', flexDirection: 'column', gap: 4 }}>
                {sourcesList.slice(0, 6).map((src) => {
                  const safeUrl = safeExternalUrl(src.url);
                  return (
                    <li key={src.url || src.name}>
                      {safeUrl ? (
                        <a href={safeUrl} target="_blank" rel="noopener noreferrer" className="inline-link">
                          {src.name}
                        </a>
                      ) : (
                        <span>{src.name}</span>
                      )}
                      {src.publisher ? ` — ${src.publisher}` : ''}
                    </li>
                  );
                })}
              </ul>
            </div>
          ) : null}
        </div>
      </div>
    </section>
  );
}


export default SourceDiscoveryVisualizer;
