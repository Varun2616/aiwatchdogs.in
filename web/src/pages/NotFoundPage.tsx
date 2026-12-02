import { ArrowLeft, Compass, FileSearch, Home } from 'lucide-react';
import { Link } from '../router';

interface NotFoundPageProps {
  path?: string;
}

export function NotFoundPage({ path }: NotFoundPageProps) {
  return (
    <div className="container" style={{ paddingTop: 48, paddingBottom: 64, maxWidth: 720 }}>
      <section className="card card-pad" aria-labelledby="not-found-title">
        <div className="kicker font-mono" style={{ marginBottom: 8 }}>
          HTTP 404 · PAGE NOT FOUND
        </div>
        <h1 id="not-found-title" className="font-serif" style={{ margin: '0 0 12px', fontSize: 32, lineHeight: 1.2 }}>
          We couldn’t find that page
        </h1>
        <p style={{ margin: '0 0 16px', fontSize: 15, lineHeight: 1.6, color: 'var(--ink-2)' }}>
          {path ? (
            <>
              No route matches <code className="font-mono">{path}</code> on AI Watchdogs India. It
              may have moved, or the link might have a typo.
            </>
          ) : (
            'The page you requested does not exist on AI Watchdogs India. It may have moved, or the link might have a typo.'
          )}
        </p>

        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginTop: 20 }}>
          <Link to="/" className="btn btn-primary btn-sm">
            <Home size={14} aria-hidden="true" />
            <span>Back to Home</span>
          </Link>
          <Link to="/projects" className="btn btn-secondary btn-sm">
            <Compass size={14} aria-hidden="true" />
            <span>Active Projects</span>
          </Link>
          <Link to="/findings" className="btn btn-secondary btn-sm">
            <FileSearch size={14} aria-hidden="true" />
            <span>Findings Wall</span>
          </Link>
          <Link to="/brief" className="btn btn-ghost btn-sm">
            <ArrowLeft size={14} aria-hidden="true" />
            <span>One-Page Brief</span>
          </Link>
        </div>
      </section>
    </div>
  );
}
