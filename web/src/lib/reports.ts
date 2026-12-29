import reports from './reports.json';

// Only published slugs are articles. Every other /findings/:id remains an audit record.
export type Report = (typeof reports)[number];
export { reports };

export function reportForPath(path: string): Report | undefined {
  return reports.find((report) => path === `/findings/${report.slug}`);
}

export const RECORDS_PATH = '/findings?view=records';

export function isRecordsView(search: string): boolean {
  const params = new URLSearchParams(search);
  return params.get('view') === 'records' ||
    ['finding', 'mission', 'date', 'sort', 'page', 'search', 'q', 'status'].some((key) => params.has(key));
}

export function reportFile(report: Report, file: string): string {
  return `/reports/${report.slug}/${file}`;
}

export function reportDate(date: string): string {
  return new Date(date).toLocaleDateString('en-IN', {
    day: 'numeric', month: 'long', year: 'numeric', timeZone: 'Asia/Kolkata',
  });
}
