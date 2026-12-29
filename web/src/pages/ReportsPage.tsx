import { ArrowLeft, ArrowRight, Download, FileText } from 'lucide-react';
import type { ComponentType } from 'react';
import { ReportPreview } from '../components/ReportPreview';
import { RECORDS_PATH, reportDate, reportFile, reports, type Report } from '../lib/reports';
import { Georai } from '../reports/Georai';
import { Link } from '../router';

const articles: Record<string, ComponentType<{ report: Report }>> = {
  'georai-mgnrega-photos': Georai,
};

export default function ReportsPage({ report }: { report?: Report }) {
  if (!report) {
    return (
      <div className="wrap reports">
        <header className="report-bar">
          <h1 className="t-h2">Findings</h1>
          <Link className="go-link" to={RECORDS_PATH}>
            Browse audit records <ArrowRight size={16} aria-hidden="true" />
          </Link>
        </header>
        {reports.map((entry) => <ReportPreview key={entry.slug} report={entry} />)}
      </div>
    );
  }

  const Body = articles[report.slug];
  const pdf = reportFile(report, report.pdf);
  return (
    <article className="wrap report-story">
      <nav className="report-bar" aria-label="Article">
        <Link className="go-link" to="/findings"><ArrowLeft size={16} aria-hidden="true" /> All findings</Link>
        <a className="go-link" href={pdf} target="_blank" rel="noopener">
          <FileText size={17} aria-hidden="true" /> View report (PDF)
        </a>
      </nav>
      <header className="report-heading">
        <p className="report-meta"><b>{report.topic}</b>{report.location}</p>
        <h1>{report.title}</h1>
        <p className="report-summary">{report.summary}</p>
        <p className="report-byline">AI Watchdogs India <span>·</span> <time dateTime={report.date}>{reportDate(report.date)}</time></p>
      </header>
      <div className="report-body"><Body report={report} /></div>
      <footer className="report-bar">
        <Link className="go-link" to="/findings"><ArrowLeft size={16} aria-hidden="true" /> All findings</Link>
        <a href={pdf} className="go-link" download={`${report.slug}.pdf`}>
          <Download size={17} aria-hidden="true" /> Download PDF
        </a>
      </footer>
    </article>
  );
}
