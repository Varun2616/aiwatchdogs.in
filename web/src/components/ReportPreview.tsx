import { ArrowRight, FileText } from 'lucide-react';
import { reportCardImage, reportDate, reportFile, type Report } from '../lib/reports';
import { Link } from '../router';
import '../styles/reports.css';

export function ReportPreview({ report, compact = false }: { report: Report; compact?: boolean }) {
  const to = `/findings/${report.slug}`;
  const Heading = compact ? 'h3' : 'h2';
  const cardImage = reportCardImage(report.cover);
  return (
    <article className={compact ? 'report-preview is-compact' : 'report-preview'}>
      <div>
        <p className="report-meta">
          <b>{report.topic}</b>
          <time dateTime={report.date}>{reportDate(report.date)}</time>
        </p>
        <Heading><Link to={to}>{report.title}</Link></Heading>
        <p className="report-summary">{report.summary}</p>
        <div className="report-actions">
          <Link className="go-link" to={to}>Read article <ArrowRight size={18} aria-hidden="true" /></Link>
          <a className="go-link" href={reportFile(report, report.pdf)} target="_blank" rel="noopener">
            <FileText size={17} aria-hidden="true" /> View PDF
          </a>
        </div>
      </div>
      <figure>
        <Link to={to} tabIndex={-1}>
          <picture>
            {cardImage && <source type="image/webp" srcSet={reportFile(report, cardImage)} />}
            <img loading={compact ? undefined : 'lazy'} src={reportFile(report, report.cover)} alt={report.alt} width="700" height="467" />
          </picture>
        </Link>
        <figcaption>{report.credit}</figcaption>
      </figure>
    </article>
  );
}
