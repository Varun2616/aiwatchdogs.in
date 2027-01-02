import { ArrowLeft, Download, FileText } from 'lucide-react';
import type { ComponentType } from 'react';
import { ReportPreview } from '../components/ReportPreview';
import { reportDate, reportFile, reports, type Report } from '../lib/reports';
import { Georai } from '../reports/Georai';
import { Banda, Sujanpur, Zaffargadh } from '../reports/MapRecords';
import { Ernakulam, Ganjam } from '../reports/Mplads';
import { Panchayat } from '../reports/Panchayat';
import { ProofPhotos } from '../reports/ProofPhotos';
import { PublicWorksPhotos } from '../reports/PublicWorksPhotos';
import { Bilaspur, GovernmentData, Outbreaks } from '../reports/PublicRecords';
import { Link } from '../router';

const articles: Record<string, ComponentType<{ report: Report }>> = {
  'proof-of-work-photos-30-dec-2026': ProofPhotos,
  'public-works-photos-29-dec-2026': PublicWorksPhotos,
  'georai-mgnrega-photos': Georai,
  'ernakulam-mplads-lights': Ernakulam,
  'ganjam-mplads-photo-date': Ganjam,
  'banda-school-meal-inspections': Banda,
  'zaffargadh-mgnrega-soak-pits': Zaffargadh,
  'sujanpur-mgnrega-photo-reuse': Sujanpur,
  'weekly-outbreak-reports': Outbreaks,
  'bilaspur-water-coolers': Bilaspur,
  'government-website-records': GovernmentData,
  'tekuatar-paver-blocks': Panchayat,
  'milak-kazi-road-drain': Panchayat,
  'khori-bari-school-repair': Panchayat,
  'keralassery-pit-photos': Panchayat,
  'ghuriyawan-drain-locations': Panchayat,
  'katiyari-solar-panel': Panchayat,
  'pipalgoan-drainage-photos': Panchayat,
};

export default function ReportsPage({ report }: { report?: Report }) {
  if (!report) {
    return (
      <div className="wrap reports">
        <header className="report-bar">
          <h1 className="t-h2">Findings</h1>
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
        <p className="report-byline">
          AI Watchdogs India <span>·</span> Reported
          {' '}<time dateTime={report.date}>{reportDate(report.date)}</time>
          <span>·</span> Checked <time dateTime={report.checked}>{reportDate(report.checked)}</time>
        </p>
        <p className="report-byline">
          How we checked this: we compared the article with the official records linked in it on{' '}
          {reportDate(report.checked)}. Those records can change or be taken down later.
        </p>
        {report.posts.length > 0 && (
          <p className="report-byline">
            On X{' '}
            {report.posts.map((url, index) => (
              <a key={url} href={url}>
                {index > 0 && 'Follow-up by '}@{new URL(url).pathname.split('/')[1]}
              </a>
            ))}
          </p>
        )}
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
