import { ArrowLeft, Compass, FileSearch, Home } from 'lucide-react';
import { Link } from '../router';

interface NotFoundPageProps {
  path?: string;
}

export function NotFoundPage({ path }: NotFoundPageProps) {
  return (
    <div className="container not-found">
      <section className="not-found-sheet" aria-labelledby="not-found-title">
        <p className="not-found-code t-num" aria-hidden="true">
          404
        </p>
        <div className="kicker page-head-kicker">HTTP 404 · Page not found</div>
        <h1 id="not-found-title" className="page-head-title">
          We couldn’t find that page
        </h1>
        <p className="page-head-lead">
          {path ? (
            <>
              No route matches <code className="font-mono">{path}</code> on AI Watchdogs India. It
              may have moved, or the link might have a typo.
            </>
          ) : (
            'The page you requested does not exist on AI Watchdogs India. It may have moved, or the link might have a typo.'
          )}
        </p>

        <div className="not-found-actions">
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
