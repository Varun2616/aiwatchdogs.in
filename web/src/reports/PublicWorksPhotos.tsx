import { reportFile, type Report } from '../lib/reports';
import { Cover } from './ReportFigures';
import { bhuvanRecord } from './bhuvanRecord';

export function PublicWorksPhotos({ report }: { report: Report }) {
  const pdf = reportFile(report, report.pdf);
  return (
    <>
      <Cover report={report}>
        Gha. Pargaon, Beed district, Maharashtra. Compare the rope, the green sheet and the
        roofline in Bhuvan records <a href={report.source}>229526703</a> and{' '}
        <a href={bhuvanRecord(229526921)}>229526921</a>.
      </Cover>
      <p>
        Six MGNREGA work codes carry the same shelter scene. The other four records are{' '}
        <a href={bhuvanRecord(229526781)}>229526781</a>,{' '}
        <a href={bhuvanRecord(229526935)}>229526935</a>,{' '}
        <a href={bhuvanRecord(229861601)}>229861601</a> and{' '}
        <a href={bhuvanRecord(229945562)}>229945562</a>. In both photos for 229861601, a
        mouse pointer appears on the wall above the buffalo.
      </p>
      <p>
        The six works account for <strong>₹8,77,342</strong> in recorded spending. That
        amount is already included in the wider Beed total of ₹2,80,56,166. Across Gha.
        Pargaon and Yeolwadi, 127 records fell into 37 groups of matching scenes. Four
        work codes appeared twice, leaving 123 distinct works.
      </p>
      <h2>What the photographs can tell us</h2>
      <p>
        In <a href={pdf + '#page=2'}>Gonda</a>, three files filled all 32 completion photo
        slots across 15 works. One file appeared in seven records and the other two
        appeared in four records each. Comparing the photos with site measurements could help identify
        which repairs they document.
      </p>
      <p>
        In <a href={pdf + '#page=5'}>Ahilyanagar</a>, the first photos for 32 works marked
        complete on 28 and 29 December carry location stamps within 1.63 metres of one
        another. The <a href="https://mplads.mospi.gov.in/digigov/dashboard.html">MPLADS
        records</a> for a community hall in Deothan and paving in Rampur show computer
        taskbars. The stamps may reflect a common place where someone photographed a screen.
      </p>
      <p>
        In <a href={pdf + '#page=11'}>Ganganagar</a>, nine villages used one pump house
        photograph. The <a href="https://ejalshakti.gov.in/jjm/citizen_corner/VillageInformation.aspx">Jal
        Jeevan Mission register</a> lists scheme 20038394 for all nine. A joint event
        could explain the shared photo. Village resolutions would help establish what
        residents certified in each place.
      </p>
      <p className="report-note">
        <a href={pdf}>Read all 11 findings and open the source records (PDF)</a>.
        The photos alone cannot establish that work was missing or that public money was lost.
      </p>
    </>
  );
}
