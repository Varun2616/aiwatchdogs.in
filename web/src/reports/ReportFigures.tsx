import type { ReactNode } from 'react';
import { reportFile, type Report } from '../lib/reports';

export function Cover({ report, children }: { report: Report; children: ReactNode }) {
  return (
    <figure className="report-comparison report-cover">
      <a href={report.source}>
        <img src={reportFile(report, report.cover)} alt={report.alt} />
      </a>
      <figcaption>{children}</figcaption>
    </figure>
  );
}

type Photo = { file: string; alt: string; label: string; url?: string; detail?: ReactNode };

export function PhotoSet({ report, photos, children, crop = false }: {
  report: Report;
  photos: Photo[];
  children: ReactNode;
  crop?: boolean;
}) {
  return (
    <figure className="report-comparison">
      <div className={`report-photos${photos.length === 3 ? ' three' : ''}${crop ? ' crop' : ''}`}>
        {photos.map(({ file, alt, label, url, detail }) => (
          <div key={file}>
            <a href={url ?? reportFile(report, file)}>
              <img src={reportFile(report, file)} alt={alt} />
              {label}
            </a>
            {detail}
          </div>
        ))}
      </div>
      <figcaption>{children}</figcaption>
    </figure>
  );
}
