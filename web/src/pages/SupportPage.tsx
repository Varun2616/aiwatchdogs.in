import { ArrowUpRight, ShieldCheck } from 'lucide-react';
import { CflMark } from '../components/CflMark';
import { CFL_LINKS } from '../lib/socials';
import { Link } from '../router';

export function SupportPage() {
  return (
    <div className="container treasury-page">
      <header className="support-hero">
        <div>
          <p className="kicker cfl-credit">
            <CflMark />
            <span>
              A <Link to={CFL_LINKS.home} target="_blank" className="inline-link">Centre for Liberty</Link> project
            </span>
          </p>
          <h1 className="page-head-title">Support AI Watchdogs India</h1>
          <Link to={CFL_LINKS.donate} target="_blank" className="btn btn-primary">
            Donate to the Centre for Liberty <ArrowUpRight size={18} aria-hidden="true" />
          </Link>
          <p className="support-reference">
            Please include your name (or email) and “AI Watchdogs” in the transfer reference so
            we can record your contribution correctly towards the AI Watchdogs India project.
            The Centre for Liberty receives and reports donations.
          </p>
        </div>
        {/* A QR code helps someone reading on a computer donate from their phone; on a phone the button above does the same job. */}
        <figure className="support-qr">
          <img src="/cfl-donate.png" width="185" height="185" alt="Scan to open the Centre for Liberty donation page" />
          <figcaption>Scan to donate from your phone</figcaption>
        </figure>
      </header>
      <div className="support-independence">
        <div className="card card-pad-sm" style={{ display: 'flex', alignItems: 'flex-start', gap: 10 }}>
          <ShieldCheck size={16} style={{ color: 'var(--ep-verified-fg)', flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
          <div style={{ fontSize: 13.5, lineHeight: 1.55, color: 'var(--ink-2)' }}>
            <strong>Editorial independence:</strong> Donors never pick projects, touch findings or
            edit RTI drafts.
          </div>
        </div>
      </div>
    </div>
  );
}
