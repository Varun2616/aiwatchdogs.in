import { reportFile, type Report } from '../lib/reports';
import groups from './bhuvan.json';
import { Cover, PhotoSet } from './ReportFigures';
import { bhuvanRecord } from './bhuvanRecord';

function Records({ block }: { block: keyof typeof groups }) {
  return (
    <figure className="report-comparison">
      <details>
        <summary>Open the Bhuvan records by panchayat</summary>
        {Object.entries(groups[block]).map(([place, ids]) => (
          <section key={place}>
            <b>{place}</b>
            <div>{ids.map(id => <a key={id} href={bhuvanRecord(id)}>{id}</a>)}</div>
          </section>
        ))}
      </details>
    </figure>
  );
}

export function Sujanpur({ report }: { report: Report }) {
  return (
    <>
      <PhotoSet report={report} photos={[
        { file: 'canal.jpg', alt: report.alt, label: 'Sahar 1 · Haler 2' },
        { file: 'drain.jpg', alt: 'A second view of the channel in both records', label: 'Sahar 2 · Haler 1' },
      ]}>
        Both photographs appear in the <a href={bhuvanRecord(229747548)}>Sahar canal</a> and
        the <a href={bhuvanRecord(229747857)}>Haler drain</a> files on Bhuvan. Select a picture to see it at full size.
      </PhotoSet>
      <p>
        In Sahar, the MGNREGA entry for a canal lists expenditure of ₹6,65,704.
        In Haler, an entry for a drain lists ₹64,022. The first points of the two lines
        on the <a href={report.source}>government’s map</a> are 7.64 km apart.
        Each record uses the other’s second photograph as its first.
      </p>
      <h2>How often did the files repeat?</h2>
      <p>
        We compared 260 photos from 129 Stage 3 records in Sujanpur block dated 14–16 December.
        We used the full SHA-256 checksum of each file and counted a match only when the same
        file appeared under different work codes. Of 175 distinct files, 30 met that test.
      </p>
      <p>
        The <a href={report.posts[0]}>27 December post</a> reported 57 works. Our check found
        59 records with matches across ten panchayats. Counting each work code once leaves
        <strong> 56 distinct works</strong>. We could not establish why the earlier count differed.
      </p>
      <Records block="sujanpur" />
      <p>
        Of the 56 codes, 26 show positive expenditure and 30 show zero. Adding the unskilled
        labour and material or skilled labour amounts once per work gives ₹28,71,408.20.
        The figure describes recorded spending. Identical files alone cannot establish a loss
        or tell us which site the photographs show.
      </p>
      <p className="report-note">
        Download the <a href={reportFile(report, 'photos.csv')}>260 photo entries and checksums (CSV)</a> or
        the <a href={reportFile(report, 'works.csv')}>126 distinct work codes and amounts (CSV)</a>.
        Both tables link to the original records.
      </p>
    </>
  );
}

export function Zaffargadh({ report }: { report: Report }) {
  return (
    <>
      <Cover report={report}>Each dot marks a Stage 3 entry in the government’s GeoMGNREGA data. Colours show the panchayat named in the record.</Cover>
      <p>
        At 13:29 on 2 December, the system recorded a GPS tag for a community soak pit in
        Theegaram. Thirteen minutes later it recorded another for Suraram, 1.22 metres
        away. The two entries list ₹13,262.80 and ₹12,445 in expenditure respectively.
      </p>
      <PhotoSet report={report} photos={[
        { file: 'theegaram.jpg', alt: 'Bare ground in the Theegaram soak pit file', label: 'Theegaram · 229401030', url: bhuvanRecord(229401030) },
        { file: 'suraram.jpg', alt: 'A patch of bare ground in the Suraram file', label: 'Suraram · 229402014', url: bhuvanRecord(229402014) },
      ]}>
        The first photograph from each Bhuvan entry. All four files in the two records differ.
      </PhotoSet>
      <h2>Five panchayats in a small area</h2>
      <p>
        The original post showed several groups of points. We checked the one containing
        these two examples. We searched <a href={report.source}>Bhuvan’s map</a> for
        Stage 3 community soak pits in Zaffargadh block from 1 to 9 December, then selected
        records within 14 metres of the Theegaram tag.
      </p>
      <p>
        That gave us 17 distinct work codes, all tagged on 2 December. Comparing all
        136 pairs of positions gave a maximum distance of 13.61 metres. Recorded
        expenditure for the 17 works totalled ₹1,62,715.46.
      </p>
      <Records block="zaffargadh" />
      <p>
        GPS error could account for small gaps between points. The photos lack a landmark
        that identifies either site. Fresh measurements and a site register would help
        establish where the pits are and which record belongs to each.
      </p>
      <p className="report-note">
        The <a href={reportFile(report, 'works.csv')}>17-row comparison (CSV)</a> includes
        full map coordinates, work codes, spending and distances from the Theegaram point.
        The short record pages round some coordinates.
      </p>
    </>
  );
}

export function Banda({ report }: { report: Report }) {
  return (
    <>
      <Cover report={report}>The inspection times for 12 different school codes in Banda block on 26 December, drawn from Madhya Pradesh’s PM POSHAN map.</Cover>
      <p>
        The first school appeared at 15:34. Four more entries followed by 15:52. After a
        12-minute gap, seven further schools appeared between 16:04 and 16:35.
        All 12 entries carry the same inspector identifier and exactly the same latitude and longitude.
      </p>
      <h2>What the public map records</h2>
      <p>
        We checked the <a href={report.source}>state’s seven-day inspection map</a> for
        23–29 December. The entries for the 12 schools in Sagar district each say
        the school was open and a midday meal was served. The public view does not
        explain whether a time marks a visit, an entry saved on a device or a later submission.
      </p>
      <p>
        The <a href="https://pmposhan.mp.gov.in/Inspections/Default.aspx">full inspection reports</a> require
        sign-in. We could not independently check the original photographs behind the previews
        in the post. A visit log and the original capture times would help determine why the locations coincide.
        These entries alone cannot establish whether meals were served or visits took place.
      </p>
      <p className="report-note">
        The live map changes each day. Our <a href={reportFile(report, 'inspections.csv')}>dated comparison (CSV)</a> uses
        numbers in place of school names and omits inspector details and precise coordinates.
      </p>
    </>
  );
}
