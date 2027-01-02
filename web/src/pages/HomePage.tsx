import { ArrowRight, CirclePlay } from 'lucide-react';
import { ReportPreview } from '../components/ReportPreview';
import { reports } from '../lib/reports';
import { ChangelogCard } from '../components/ChangelogCard';
import { CflMark } from '../components/CflMark';
import { CFL_LINKS } from '../lib/socials';
import '../styles/home.css';
import { Link } from '../router';

/** Latest releases shown beside the transparency links. */
const HOME_CHANGELOG_ITEMS = 6;

// Both layers use the same cached file. The dark theme preserves the original flag colours.
const PARLIAMENT_ART = {
  src: '/media/parliament-watchdog.webp',
  srcSet: '/media/parliament-watchdog-small.webp 768w, /media/parliament-watchdog.webp 1536w',
  sizes: '(max-width: 480px) 100vw, (max-width: 760px) 480px, (min-width: 1608px) 900px, 56vw',
  width: 1536,
  height: 1024,
};

// The pipeline in four steps, matching /how-it-works.
const METHOD_STEPS = [
  {
    title: 'An AI agent reads public records',
    body: 'Our swarms of AI agents go through data that governments in India have published.',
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

export function HomePage() {
  return (
    <div className="hp">
      <section className="hp-hero" aria-labelledby="hp-hero-title">
        <div className="hp-hero-main">
          <p className="hp-hero-kicker">
            <CflMark />
            <Link to={CFL_LINKS.home} target="_blank" className="inline-link">
              A Centre for Liberty project
            </Link>
          </p>
          <h1 id="hp-hero-title" className="hp-hero-title">
            A coordinated AI agent swarm <em>auditing the government.</em>
          </h1>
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
