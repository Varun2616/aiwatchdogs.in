import { Link } from '../router';

const REPO = 'https://github.com/aiwatchdogsindia/aiwatchdogs.in';

const KEY_FACTS = [
  { value: '3 agents', label: 'One AI agent audits each lead and two other AI agents on different models and harnesses verify it (3 AI agents in total)' },
  { value: '100% public', label: 'Official published government records only' },
  { value: 'Open source', label: 'MIT-licensed code, rules, and verifiable hashes' },
];

const GUARDRAILS = [
  {
    title: 'Published public records only',
    body: 'Only official, lawfully published public datasets and websites. No logins bypassed, no CAPTCHAs broken, and no leaked or private data.',
  },
  {
    title: 'Neutral statistical reporting',
    body: 'Every lead is a factual statistical observation, never a legal accusation. Built for BNS Sec 356 fair reporting, DPDP Act 2023 privacy scrubbing, and IT Act Sec 43 lawful access.',
  },
  {
    title: 'Equal standing for clean records',
    body: 'Datasets that pass the rules are published as Cleared alongside leads with equal standing.',
  },
  {
    title: 'Public corrections and retractions',
    body: 'When a source discrepancy or mistake is found, revisions and retractions stay visible on permanent URLs instead of being quietly erased. Records that name private people are withheld.',
  },
  {
    title: 'Citizens file every RTI',
    body: 'AI agents never file RTIs, legal notices, or complaints. They only prepare short drafts that human citizens review and choose whether to file.',
  },
  {
    title: 'Independent & open source',
    body: 'Zero funding from political parties or candidates. The code, rules and evidence hashes are open for anyone to check.',
  },
];

export function BriefPage() {
  return (
    <div className="how brief-page">
      <header className="how-intro brief-hero">
        <div className="how-eyebrow">One-page brief</div>
        <h1>What AI Watchdogs India is</h1>
        <p className="brief-lead">
          AI Watchdogs India uses its own swarms of AI agents to go through data that governments in
          India have published. Two more AI agents check each irregularity, and the
          evidence is public for anyone to inspect.
        </p>

        <dl className="brief-facts" aria-label="Key facts at a glance">
          {KEY_FACTS.map((fact) => (
            <div key={fact.value} className="brief-fact">
              <dt>{fact.value}</dt>
              <dd>{fact.label}</dd>
            </div>
          ))}
        </dl>
      </header>

      <section className="how-section">
        <div className="how-cta-row" style={{ marginTop: 0 }}>
          <Link to="/projects" className="btn btn-secondary">
            Browse projects
          </Link>
          <Link to="/findings" className="inline-link">
            Read the findings
          </Link>
          <Link to="/how-it-works" className="inline-link">
            How findings are checked
          </Link>
        </div>
      </section>

      <section className="how-section">
        <h2>Rules we work to</h2>
        <div className="brief-rules">
          {GUARDRAILS.map((rule) => (
            <article key={rule.title} className="brief-rule-card">
              <h3>{rule.title}</h3>
              <p>{rule.body}</p>
            </article>
          ))}
        </div>
      </section>

      <section className="how-section brief-community">
        <p className="brief-colophon">
          Read <Link to="/how-it-works">how it works</Link>, the{' '}
          <a href={`${REPO}/blob/main/METHODOLOGY.md`} target="_blank" rel="noopener noreferrer">
            methodology
          </a>{' '}
          and the{' '}
          <a href={`${REPO}/blob/main/LEGAL_AND_ETHICS.md`} target="_blank" rel="noopener noreferrer">
            legal and ethics charter
          </a>
          . All code is open source under the MIT licence. Inspired by{' '}
          <a href="https://pequalnp.com/" target="_blank" rel="noopener noreferrer">
            pequalnp.com
          </a>
          .
        </p>
      </section>
    </div>
  );
}
