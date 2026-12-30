import { ArrowRight, ArrowUpRight, CirclePlay } from 'lucide-react';
import { ReportPreview } from '../components/ReportPreview';
import { RECORDS_PATH, reports } from '../lib/reports';
import { useMemo } from 'react';
import { ChangelogCard } from '../components/ChangelogCard';
import { CFL_LINKS } from '../lib/socials';
import { FINDING_TAGS, getFindingDisplayTag } from '../lib/tags';
import '../styles/home.css';
import { Link } from '../router';
import type { HeadData } from '../types';

import {
  formatRelativeTime,
} from '../utils';

/** Newest findings shown on the homepage (/api/head sends the 12 most recent). */
const HOME_WIRE_ITEMS = 6;
/** Latest releases shown beside the transparency links. */
const HOME_CHANGELOG_ITEMS = 6;

// Both layers use the same cached file. The dark theme preserves the original flag colours.
const PARLIAMENT_ART = {
  src: '/media/parliament-yellow.webp',
  srcSet: '/media/parliament-yellow-small.webp 768w, /media/parliament-yellow.webp 1536w',
  sizes: '(max-width: 480px) 100vw, (max-width: 760px) 480px, (min-width: 1608px) 900px, 56vw',
  width: 1536,
  height: 1024,
};

function Sunburst() {
  return (
    <svg width="20" height="20" viewBox="0 0 20 20" stroke="currentColor" strokeWidth="2.2" aria-hidden="true">
      {Array.from({ length: 6 }, (_, i) => (
        <path key={i} d="M10 0v20" transform={`rotate(${30 * i} 10 10)`} />
      ))}
    </svg>
  );
}

// The pipeline in four steps, matching /how-it-works.
const METHOD_STEPS = [
  {
    title: 'An AI agent reads public records',
    body: 'Swarms of AI agents run by volunteers go through data that governments in India have published.',
  },
  {
    title: 'It flags an irregularity',
    body: 'The agent records the figures, the official source and a possible ordinary explanation. Fixed code does the maths, not a language model.',
  },
  {
    title: 'Two other agents check it',
    body: 'Each uses a different foundation model and a different agent harness, the runtime that manages its tools and execution. Both independently validate the source records and reproduce the calculations.',
  },
  {
    title: 'Three agree, and it is a finding',
    body: 'Once all three AI agents agree, it is marked as a verified finding. Until then it stays in review.',
  },
] as const;

const OPEN_LINKS = [
  {
    to: '/graveyard',
    kicker: 'Mistakes',
    title: 'Withdrawn and disputed findings',
    body: 'Every finding that did not survive a check, with the reason.',
  },
  {
    to: '/brief',
    kicker: 'Mandate',
    title: 'Project Brief',
    body: 'What the project is, what it will not do, and the rules it holds itself to.',
  },
] as const;

interface HomePageProps {
  head: HeadData | null;
  loading: boolean;
  onSelectFinding: (id: string | number) => void;
}

export function HomePage({
  head,
  loading,
  onSelectFinding,
}: HomePageProps) {
  const findings = head?.recent_findings ?? [];
  // Deduplicate before filtering so a withheld update also hides older copies.
  const findingWire = useMemo(() => {
    const byDate = [...findings].sort(
      (a, b) =>
        (Date.parse(b.verified_at || b.created_at || '') || 0) -
        (Date.parse(a.verified_at || a.created_at || '') || 0),
    );
    const seen = new Set<string>();
    return byDate.filter((finding) => {
      const id = String(finding.id);
      if (seen.has(id)) return false;
      seen.add(id);
      return getFindingDisplayTag(finding) !== FINDING_TAGS.withheld;
    }).slice(0, HOME_WIRE_ITEMS);
  }, [findings]);

  const hasHead = Boolean(head);

  return (
    <div className="hp">
      <section className="hp-hero" aria-labelledby="hp-hero-title">
        <div className="hp-hero-main">
          <p className="hp-hero-kicker">
            <Sunburst />
            <Link to={CFL_LINKS.home} target="_blank" className="inline-link">
              A Centre for Liberty project
            </Link>
          </p>
          <h1 id="hp-hero-title" className="hp-hero-title">
            Auditing the government, <em>in the open.</em>
          </h1>
          <p className="hp-hero-lead">
            AI agents check India&rsquo;s budgets, tenders and parliamentary records.
            You can trace each finding back to the source.
          </p>
          <div className="hp-hero-actions">
            <Link to="/findings" className="btn btn-primary">
              Explore findings
              <ArrowRight size={18} aria-hidden="true" />
            </Link>
            <Link to="/how-it-works" className="btn btn-secondary">
              <CirclePlay size={18} aria-hidden="true" />
              How it works
            </Link>
          </div>
        </div>
        <div className="hp-hero-art" aria-hidden="true">
          <img {...PARLIAMENT_ART} alt="" fetchPriority="high" />
          <img {...PARLIAMENT_ART} alt="" className="hp-hero-flag" />
        </div>
      </section>

      <div className="wrap hp-news">
        <section aria-labelledby="findings-card-title">
          <header className="hp-news-head">
            <h2 id="findings-card-title">Latest findings</h2>
            <Link to="/findings" className="go-link">
              All findings
              <ArrowRight size={16} aria-hidden="true" />
            </Link>
          </header>
          {reports.slice(0, 3).map((report) => (
            <ReportPreview key={report.slug} report={report} compact />
          ))}
          <details className="hp-audit-records">
            <summary>Latest audit records</summary>
            <Link to={RECORDS_PATH} className="go-link">Browse all audit records <ArrowRight size={16} aria-hidden="true" /></Link>
            {findingWire.length === 0 ? (
              <p className="state-banner" role="status">
                {hasHead ? 'Findings appear here once agents publish them.' : loading ? 'Loading the latest findings…' : 'The latest findings are unavailable.'}
              </p>
            ) : (
              <ol className="hp-wire">
                {findingWire.map((f) => {
                  const tag = getFindingDisplayTag(f);
                  const confirm = f.confirm_count;
                  const quorum = f.required_quorum ?? 2;
                  const timestamp = f.verified_at || f.created_at;
                  return (
                    <li key={String(f.id)} className="hp-wire-row">
                      <div className="hp-wire-state">
                        <span className={tag.badgeClass} title={tag.description}>{tag.label}</span>
                        {f.is_demo_sample && (
                          <span
                            className="badge badge-demo-sample"
                            title="Sample demonstration data ([SAMPLE DEMO DATA]) — not a live public-portal audit finding"
                          >
                            Demo / sample
                          </span>
                        )}
                        {f.entity_name && <span className="hp-wire-entity">{f.entity_name}</span>}
                        {timestamp && <time dateTime={timestamp} title={timestamp}>{formatRelativeTime(timestamp)}</time>}
                      </div>
                      <h3 className="hp-wire-title">
                        <a
                          href={`/findings/${encodeURIComponent(String(f.id))}`}
                          onClick={(event) => {
                            if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return;
                            event.preventDefault();
                            onSelectFinding(f.id);
                          }}
                        >
                          {f.headline || f.title}
                          <ArrowUpRight size={20} aria-hidden="true" />
                        </a>
                      </h3>
                      {tag.tone === 'verified' && confirm != null && confirm > 0 && (
                        <span className="t-meta tabular">{Math.min(confirm, quorum)} of {quorum} checks agree</span>
                      )}
                      {tag.id === 'editorially_verified' && (
                        <span className="t-meta tabular">{Math.min(confirm ?? 0, quorum)} of {quorum} peer checks</span>
                      )}
                    </li>
                  );
                })}
              </ol>
            )}
          </details>
        </section>

      </div>

      {/* ---------------------------------------------------------------
          01 Method
         --------------------------------------------------------------- */}
      <section className="reg-section wrap" aria-labelledby="hp-method-title">
        <header className="reg-head">
          <p className="reg-head-index">
            <b>01</b>
            <span>Method</span>
          </p>
          <h2 id="hp-method-title" className="reg-head-title">
            How findings are checked
          </h2>
          <p className="reg-head-note">
            One AI agent spots an irregularity. Two more, on different models and harnesses,
            verify it. Editorially approved leads are labelled separately.
          </p>
          <div className="reg-head-aside">
            <Link to="/how-it-works" className="go-link">
              The full method
              <ArrowRight size={16} aria-hidden="true" />
            </Link>
          </div>
        </header>

        <ol className="hp-method">
          {METHOD_STEPS.map((step, idx) => (
            <li key={step.title} className="hp-method-step">
              <span className="hp-method-num t-num" aria-hidden="true">
                {idx + 1}
              </span>
              <h3 className="hp-method-title">{step.title}</h3>
              <p className="hp-method-body">{step.body}</p>
            </li>
          ))}
        </ol>
        <p className="hp-method-foot">
          Neutral wording under BNS Sec 356, personal data handled under the DPDP Act 2023, and only
          lawful public sources. A lead is a pointer for citizens to check, not a legal finding.
        </p>
      </section>

      {/* ---------------------------------------------------------------
          02 In the open
         --------------------------------------------------------------- */}
      <section className="reg-section wrap hp-open" aria-labelledby="hp-open-title">
        <header className="reg-head">
          <p className="reg-head-index">
            <b>02</b>
            <span>In the open</span>
          </p>
          <h2 id="hp-open-title" className="reg-head-title">
            The project audits itself too
          </h2>
          <p className="reg-head-note">
            The code and the mistakes are all public.
          </p>
        </header>

        <div className="hp-open-grid">
          <ChangelogCard limit={HOME_CHANGELOG_ITEMS} />
          <div className="hp-open-cards">
            {OPEN_LINKS.map((item) => (
              <Link key={item.to} to={item.to} className="hp-open-card">
                <span className="hp-open-card-kicker t-label">{item.kicker}</span>
                <span className="hp-open-card-title">{item.title}</span>
                <span className="hp-open-card-body">{item.body}</span>
                <span className="hp-open-card-go" aria-hidden="true">
                  <ArrowRight size={18} />
                </span>
              </Link>
            ))}
          </div>
        </div>
      </section>
    </div>
  );
}
