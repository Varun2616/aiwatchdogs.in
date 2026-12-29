import type { Report } from '../lib/reports';
import { Link } from '../router';
import { Cover } from './ReportFigures';

export function Outbreaks({ report }: { report: Report }) {
  return (
    <>
      <Cover report={report}>
        Detail from the National Centre for Disease Control’s
        <a href="https://idsp.mohfw.gov.in/WriteReadData/l892s/5773512371797321668.pdf"> week 41 report</a>.
        The map covers outbreaks reported from 5 to 11 October 2026.
      </Cover>
      <p>
        On 19 December, someone looking for a national weekly account of disease outbreaks
        could follow the <a href={report.source}>Integrated Disease Surveillance Programme archive</a> as
        far as week 41. The report for that week says 17 states and union territories submitted a report.
      </p>
      <p>
        Piyush Bodaa <a href={report.posts[1]}>returned to the archive on 23 December</a>.
        When we checked again on 29 December, the 2026 row still ended at week 41.
        By Sunday 27 December, another 11 full weeks had passed.
      </p>
      <h2>A gap in the public record</h2>
      <p>
        The archive lets readers follow district alerts and the responses that states report.
        We found no weekly links for weeks 42 through 52 on this page. That leaves readers
        unable to follow more recent developments through this series.
      </p>
      <p>
        Publication can lag behind field reporting. The archive alone cannot tell us when
        officials received alerts or what action they took. A log showing when each report
        reached the programme and when it appeared online would distinguish the two dates.
      </p>
    </>
  );
}

export function Bilaspur({ report }: { report: Report }) {
  return (
    <>
      <Cover report={report}>
        The <a href={report.source}>Government e Marketplace bid</a> issued on 11 November.
        The price comes from a separate award listing.
      </Cover>
      <p>
        Chhattisgarh’s School Education Department sought 50 storage water coolers for
        Bilaspur under bid GEM/2026/B/8263258. The specification calls for each unit to
        cool 80 litres per hour, hold 120 litres and dispense water through three taps.
        It also sets a 950-watt power limit and a minimum one-year warranty.
      </p>
      <h2>Where the ₹1 crore figure comes from</h2>
      <p>
        <a href="https://tenderkart.in/tender/e4f03f24-bc62-4c98-8a59-e764e3bd3093">TenderKart’s award listing</a> gives
        contract number GEMC-511687746785001 and a unit price of ₹2,00,000.
        At 50 units that comes to ₹1,00,00,000. The government bid confirms the quantity
        and specifications. The award figure comes from TenderKart, a secondary source.
      </p>
      <p>
        The <a href={report.posts[0]}>original post</a> and a
        <a href="https://x.com/aiwatchdogsin/status/2135997847346839587"> follow-up video on 24 December</a> raised
        questions about the price. We could not independently verify the comparison prices.
        A useful comparison would require the same capacity and warranty, with taxes,
        freight and installation accounted for on both sides.
      </p>
      <p>
        The signed order, invoices, delivery acknowledgements and payment record would show
        what the department received and paid. The listed value alone cannot establish an overcharge.
      </p>
    </>
  );
}

export function GovernmentData({ report }: { report: Report }) {
  return (
    <>
      <Cover report={report}>Each column represents a week in the Tea Board’s 2026 table for total tea sold at Indian auctions. Orange marks a second row for the same date.</Cover>
      <p>
        In the <a href={report.source}>Tea Board’s weekly auction prices</a>, the week
        ending 20 June appears with a Kolkata figure of 301.81 (268.40). Farther down
        the table the same date appears with the same figure. That pattern extends
        all the way back to 3 January.
      </p>
      <p>
        The <a href={report.posts[0]}>19 December review</a> showed 74 rows for 49 weekly dates.
        When we recounted the total tea table on 29 December, it included another week,
        ending 19 December. We counted 75 rows for 50 dates. The 25 weeks from 3 January
        through 20 June each appeared twice.
      </p>
      <p>
        A reader averaging the rows would give each of those weeks twice the weight of a
        later week. The repeated rows do not tell us whether the underlying auction totals
        contain any duplication.
      </p>
      <h2>A bulletin dated before the month it covers</h2>
      <p>
        The <a href="https://fert.gov.in/documents/reports/monthly-bulletin">Department of Fertilizers</a> lists
        31 March 2025 beside the English monthly bulletin for October 2026. The
        <a href="https://fert.gov.in/sites/default/files/2026-11/Monthly%20Bulletin%20month%20of%20October%202026.pdf"> linked PDF</a> covers
        October 2026. The listing leaves the actual publication date unclear.
      </p>
      <h2>What else was still visible</h2>
      <p>
        On the <a href="https://darrang.assam.gov.in/">Darrang district homepage</a> in Assam,
        the Events section carried a “New” label above items dated November 2021, with
        placeholder text in the descriptions. The
        <a href="https://www.isro.gov.in/MonthlySummary.html"> Department of Space’s monthly summary page</a> ended
        at March–April 2025. We also checked the separate
        <Link to="/findings/weekly-outbreak-reports"> national outbreak archive</Link>.
      </p>
      <p>
        The <a href="https://ahd.uk.gov.in/contact-us/">Uttarakhand Animal Husbandry Department</a> still
        had “[email id of WIM]” in a sentence directing feedback to its website manager.
        The <a href="https://megspb.gov.in/contact.html">Meghalaya State Planning Board</a> presented
        contact information as a picture with the alternative text “Centered image”.
        A screen reader reading that label aloud would miss the contact details in the picture.
      </p>
      <p className="report-note">
        We revisited these examples from the December review on 29 December. This was a check
        of the named pages. It cannot tell us how common these issues are across government websites.
      </p>
    </>
  );
}
