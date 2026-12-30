import type { ReactNode } from 'react';
import { reportFile, type Report } from '../lib/reports';
import { PhotoSet } from './ReportFigures';
import { bhuvanRecord } from './bhuvanRecord';

const MPLADS = 'https://mplads.mospi.gov.in/digigov/dashboard.html';

// Opens the record with its before, during and completion photos.
const record = (id: number) => `${bhuvanRecord(id)}&stage=all&block_code=all`;

function Record({ id }: { id: number }) {
  return <a href={record(id)}>{id}</a>;
}

export function ProofPhotos({ report }: { report: Report }) {
  const pdf = reportFile(report, report.pdf);
  const wide = (file: string, alt: string, caption: ReactNode) => (
    <figure className="report-comparison report-cover">
      <a href={reportFile(report, file)}><img src={reportFile(report, file)} alt={alt} loading="lazy" /></a>
      <figcaption>{caption}</figcaption>
    </figure>
  );
  return (
    <>
      <PhotoSet report={report} photos={[
        { file: 'canal-before.jpg', alt: 'Workers bending over the bed of a deep earthen canal', label: 'Progress photo, 21 April 2025', url: record(230137724) },
        { file: 'canal-filed.jpg', alt: 'The same canal, trees and shadows with no workers', label: 'Completion photo, filed 30 December 2026', url: record(230137724) },
      ]}>
        A canal in Mothakapalli panchayat, Kolar district, Karnataka. Both photos are in Bhuvan
        record <Record id={230137724} />.
      </PhotoSet>
      <p>
        On 30 December, completion photos carrying an “AI” mark were accepted for four rural
        jobs works in Mothakapalli. The portal lists the works as finished between 2021 and
        2025. The satellite time stored in each edited file still matches the older photo to
        the second.
      </p>
      <PhotoSet report={report} photos={[
        { file: 'wall-before.jpg', alt: 'Five people around a low structure painted in blue and yellow stripes, faces blurred', label: 'Progress photo, 3 April 2025', url: record(230137773) },
        { file: 'wall-filed.jpg', alt: 'The same painted structure with nobody there and an AI mark in the corner', label: 'Completion photo, filed 30 December 2026', url: record(230137773) },
      ]}>
        Five people are gone and the painted stripes have changed in
        record <Record id={230137773} />.
      </PhotoSet>
      <p>
        In the other two, a toilet near a government school (<Record id={230137695} />) and a
        second canal (<Record id={230137805} />), the date printed on a March 2024 photo was
        rubbed out. The canal record also holds a copy with the date intact.
      </p>
      {wide('ai-mark.jpg', 'Three close-ups: an AI mark, a printed date of 6 March 2024, and the same spot with the date missing',
        <>The mark on the first canal photo, then the two versions filed for the second canal.</>)}
      <p>
        The four records list ₹5,99,937 in spending, with ₹0 for the toilet. The works may have
        been finished when the portal says, with staff tidying old photos to clear a backlog.
        A fresh photo of each site would help settle it.
      </p>

      <h2>One brick wall, two projects in Wanaparthy</h2>
      <PhotoSet report={report} photos={[
        { file: 'brick-school.jpg', alt: 'A phone screen showing a brick wall under trees, filed for a school', label: 'Work 216155: school wall and toilets', url: MPLADS },
        { file: 'brick-home.jpg', alt: 'A phone screen showing the same brick wall, filed for an old age home', label: 'Work 311115: old age home wall', url: MPLADS },
      ]}>
        Completion photos for two MP fund works in Telangana. Faces are blurred by us.
      </PhotoSet>
      <p>
        A school wall with toilets (₹3,40,538) and an old age home wall (₹4,98,508) were paid
        for from different MPs’ funds. Both were marked complete on 29 December with the same
        picture, photographed off a phone screen.
      </p>
      {wide('masts.jpg', 'Four photos of striped light masts; the first two match and the last two match',
        <>Works 151561 and 151563 share a night photo. Works 151565 and 291131 share one taken at dusk.</>)}
      <p>
        Four mast light works in the same district share two more pictures. All six works
        total <strong>₹20,79,272</strong>. The wrong saved picture may have been opened while
        clearing old files, and all six works may exist.
      </p>

      <h2>Marked complete, shown unfinished</h2>
      {wide('rompalli.jpg', 'A concrete frame with half-built brick walls and no doors or windows',
        <>Community hall, Rompalli, Andhra Pradesh. MPLADS work 291503, ₹4,88,230.</>)}
      {wide('timmapura.jpg', 'Bare concrete pillars with steel rods rising from the top',
        <>Community hall, Raddera Timmapura, Karnataka. MPLADS work 291641, ₹2,99,007.</>)}
      {wide('chinapulivarru.jpg', 'A building frame held up by rows of wooden scaffolding poles',
        <>Panchayat office, Chinapulivarru, Andhra Pradesh. MPLADS work 232793, ₹9,99,266.</>)}
      <p>
        The portal marked all three complete on 29 and 30 December. The Timmapura photo is
        dated 15 October 2026, 21 days before the work was sanctioned. The Chinapulivarru
        photo is on a sheet signed in August, before both payments. Those two buildings may
        have been finished since, or the MP fund may have paid for one stage only.
      </p>

      <h2>Eight wells, one scene in Beed</h2>
      {wide('wells.jpg', 'Eight crops of the same concrete wall, rubble and tree line, each labelled with a different record number',
        <>
          Records <Record id={230136032} />, <Record id={230136033} />, <Record id={230136034} />,{' '}
          <Record id={230136035} />, <Record id={230143456} />, <Record id={230143473} />,{' '}
          <Record id={230143496} /> and <Record id={230143512} />.
        </>)}
      <p>
        One phone ID filed 43 works around Bangali Pimpla, Sushi and Tandala in Maharashtra
        between 10:24 pm on 29 December and 1:54 am the next morning. The pictures show
        daylight. Eight well records, mapped up to 6 km apart, use overlapping crops of one
        scene. They list <strong>₹30,24,700</strong> in spending.
      </p>
      {wide('sheds.jpg', 'Three photos of the same brick wall, cot and clay bowl',
        <>
          The photo at left is from June 2025, in record <Record id={230143600} />. The other two were
          filed for sheds mapped 9 km away, in records <Record id={230143767} />{' '}
          and <Record id={230143791} />.
        </>)}
      {wide('office-lettering.jpg', 'A close-up of a signboard edge with faint Google lettering across it',
        <>
          Faint “Google” lettering on the Sushi panchayat office photo, with contrast raised.
          Record <Record id={230143531} />. We cannot tell where it came from, and earlier photos
          show the office.
        </>)}
      <p>
        Site photos may have been taken earlier and photographed again from a screen at night,
        with a few mixed up. The original files would show that.
      </p>
      <p className="report-note">
        <a href={pdf}>Read all four findings (PDF)</a>. <a href={`${pdf}#page=5`}>Page 5</a> explains
        how to find each MP fund work, and <a href={`${pdf}#page=6`}>page 6</a> lists all 43 Beed
        records. The photos alone cannot establish that work was missing or that public money was
        lost. Photos: Bhuvan (NRSC, ISRO) and the MPLADS eSAKSHI portal.
      </p>
    </>
  );
}
