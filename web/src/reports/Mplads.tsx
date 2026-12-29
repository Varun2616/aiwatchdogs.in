import { reportFile, type Report } from '../lib/reports';
import { Cover, PhotoSet } from './ReportFigures';

function Lookup({ report, numbers }: { report: Report; numbers: string }) {
  return (
    <p className="report-note">
      To check the records, open the <a href={report.source}>MPLADS eSAKSHI dashboard</a>,
      select Lok Sabha, then Works Completed. Search the Work column for {numbers}.
      Open Images to see the photographs and check the expenditure table for payment status.
    </p>
  );
}

export function Ernakulam({ report }: { report: Report }) {
  return (
    <>
      <PhotoSet report={report} crop photos={[
        { file: report.cover, alt: report.alt, label: 'Chelakkal · 161000', detail: <small>28 December · 13:56:33 IST</small> },
        { file: 'kalanimattam.jpg', alt: 'The Kalanimattom Junction plaque in the second project file', label: 'Kalanimattam · 160958', detail: <small>28 December · 14:11:32 IST</small> },
      ]}>
        Details from the two eSAKSHI photos. Select either one to see the full frame, including the time and GPS stamp.
      </PhotoSet>
      <p>
        Two mini-mast lights in Ernakulam district have separate entries in the
        <a href={report.source}> MPLADS completion register</a>. Both carry the date 28 December.
        A reader checking where the lights went would find the same junction name on both plaques.
      </p>
      <p>
        The sign reads “KALANIMATTOM JUNCTION”, a spelling slightly different from Kalanimattam
        in the register. The engraved dates and the concrete base also match. The photographs
        show different angles. Their stamps place the camera positions about 5.2 metres apart,
        14 minutes and 59 seconds apart in time.
      </p>
      <h2>Two separate payments</h2>
      <p>
        The expenditure table records a successful payment of ₹1,69,261 for Kalanimattam on
        12 November. It shows another ₹1,63,554 for Chelakkal on 13 November. Together the
        entries come to ₹3,32,815.
      </p>
      <PhotoSet report={report} photos={[
        { file: 'chelakkal-mast.jpg', alt: 'Wider view of the light in the Chelakkal entry', label: 'Chelakkal record' },
        { file: 'kalanimattam-mast.jpg', alt: 'Wider view of the light in the Kalanimattam entry', label: 'Kalanimattam record' },
      ]}>The wider photographs in the two eSAKSHI records. The four files differ from one another.</PhotoSet>
      <p>
        A photo attached to the wrong record could explain the overlap. The ministry
        <a href="https://www.pib.gov.in/PressReleasePage.aspx?PRID=2235932&lang=2&reg=3"> allows officials to correct a wrongly uploaded image</a>.
        A fresh view showing the Chelakkal light, its plaque and the surrounding junction would
        help establish the location of the second installation.
      </p>
      <Lookup report={report} numbers="161000 or 160958" />
    </>
  );
}

export function Ganjam({ report }: { report: Report }) {
  return (
    <>
      <Cover report={report}>The community hall in the eSAKSHI file for work 188074. We rotated the view upright and show its original time stamp separately below.</Cover>
      <p>
        At 18:19 IST on 28 December, <a href={report.posts[0]}>Piyush Bodaa posted a photograph</a> of
        a community hall in Ustapada, Ganjam district. Printed on the photograph was a time
        still nine hours and 24 minutes away.
      </p>
      <figure className="report-comparison report-stamp">
        <img src={reportFile(report, 'stamp.jpg')} alt="Tue 29 Dec 2026 03:43:14 GMT+0530" />
        <figcaption>Detail from the portal photo. Both the printed time and the time of the post use Indian Standard Time.</figcaption>
      </figure>
      <p>
        Our saved copy bears a local file time of 16:58 on 28 December. The public post
        independently establishes that the picture was already circulating that evening.
        When we retrieved it from the <a href={report.source}>MPLADS dashboard</a> on
        29 December, the file matched the saved copy byte for byte.
      </p>
      <h2>Which clock supplied the date?</h2>
      <p>
        A device clock set ahead could explain the discrepancy. The public record gives a
        completion date of 28 December and no server receipt time. The original file and
        the server log would help establish which clock supplied the stamp.
      </p>
      <p>
        The portal records an actual cost of ₹3 lakh for the hall. Its expenditure row
        reads “Payment In-Progress”, so the entry does not establish a completed payment.
      </p>
      <Lookup report={report} numbers="188074" />
    </>
  );
}
