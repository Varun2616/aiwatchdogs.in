import type { Report } from '../lib/reports';
import { PhotoSet } from './ReportFigures';
import stories from './panchayats.json';

export function Panchayat({ report }: { report: Report }) {
  const story = stories[report.slug as keyof typeof stories];
  const pictures = story.photos.map(({ file, alt, source, stage, code, stamp, position }) => ({
    file, alt, url: source, label: stage,
    detail: <small>Activity {code}<br />{stamp}{position && <><br />{position}</>}</small>,
  }));

  return (
    <>
      <p>{story.lead}</p>
      <PhotoSet report={report} photos={pictures}>
        The <a href={report.source}>eGramSwaraj register</a> gives an upload time for each image.
        Select a photograph to open the ministry’s copy. The times do not tell us when the pictures were taken.
      </PhotoSet>
      <h2>{story.heading}</h2>
      <p>{story.detail}</p>
      <p>{story.followup}</p>
      {report.slug === 'khori-bari-school-repair' && (
        <p>AI Watchdogs India returned to the school photographs in a <a href="https://x.com/aiwatchdogsin/status/2135997847346839587">video on 24 December</a>.</p>
      )}
      <p className="report-note">
        The Ministry of Panchayati Raj lists these amounts as administrative approvals.
        The photos alone cannot establish what the panchayat paid or the current condition of the work.
      </p>
    </>
  );
}
