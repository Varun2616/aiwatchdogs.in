import { ArrowUpRight } from 'lucide-react';
import { reportFile, type Report } from '../lib/reports';

function record(id: number) {
  return `https://bhuvan-app2.nrsc.gov.in/bhugram/usrtasks/nrega_phase2/get/get_details.php?sno=${id}&uname=empty&mode=nm`;
}

// The first serial in each group is the photograph shown in the report.
const comparisons = {
  rescue: {
    records: [230076666, 230076598],
    location: 'Pandhrwadi',
    alt: 'A metal cage, two ropes and a leopard in a stone well',
    source: 'Akash Dolas / Wildlife SOS',
    url: 'https://news.wildlifesos.org/wildlife-sos-comes-to-the-rescue-of-a-drowning-leopard-in-maharashtra/',
  },
  well: {
    records: [230077504, 230095405, 230076580, 230076593, 230076606, 230076643, 230076684, 230077528, 230077581],
    location: 'Savleshwar',
    alt: 'Ripples below a red pipe inside a circular well',
    source: 'Suhasajgaonkar / Wikimedia Commons',
    url: 'https://commons.wikimedia.org/wiki/File:Water_in_well.jpg#filehistory',
  },
  pond: {
    records: [230076572],
    location: 'Manairwadi',
    alt: 'A rectangular pond with exposed earth banks and trees beyond it',
    source: 'India Water Portal / Flickr',
    url: 'https://www.flickr.com/photos/indiawaterportal/8269672896',
  },
  adobe: {
    records: [230077583, 230094998, 230095023, 230095071, 230095095, 230095217, 230095356, 230095371, 230095393, 230077512, 230077515, 230077523],
    location: 'Savleshwar',
    alt: 'Cattle beside a concrete trough under a corrugated roof',
    source: 'Adobe Stock · 515176606',
    url: 'https://t3.ftcdn.net/jpg/05/15/17/66/360_F_515176606_ucep0amVIO79s2ZY71652I1fRLfkRxIf.jpg',
  },
  shutterstock: {
    records: [230095302, 230094944, 230094963, 230095250, 230077526, 230077580, 230077589],
    location: 'Kolher',
    alt: 'A row of brown cattle feeding between blue pillars',
    source: 'Shutterstock · 1055548175',
    url: 'https://www.shutterstock.com/image-photo/cattle-shed-rural-india-600nw-1055548175.jpg',
  },
  odishavet: {
    records: [230076672, 230095071, 230095164, 230095201, 230095217, 230095261, 230095337, 230077495, 230076675, 230077087, 230077098, 230076714, 230077503, 230077507, 230077527, 230077582],
    location: 'Pandhrwadi',
    alt: 'Black and white dairy cattle tethered along a shed with white pillars',
    source: 'OdishaVet / Internet Archive',
    url: 'https://web.archive.org/web/20230626031416/https://odishavet.com/wp-content/uploads/2019/01/dairy-farming-business__odishavet.jpg',
  },
};

function Comparison({ report, name }: { report: Report; name: keyof typeof comparisons }) {
  const { alt, records, source, location, url } = comparisons[name];
  const loading = name === 'rescue' ? 'eager' : 'lazy';
  return (
    <figure className="report-comparison">
      <div className="report-pair">
        <a href={record(records[0])} target="_blank" rel="noreferrer">
          <span>Bhuvan · Stage 3</span>
          <img loading={loading} src={reportFile(report, `${name}-bhuvan.jpg`)} alt={`Completion photo. ${alt}`} />
          {location} · {records[0]} <ArrowUpRight size={15} aria-hidden="true" />
        </a>
        <a href={url} target="_blank" rel="noreferrer">
          <span>Published online</span>
          <img loading={loading} src={reportFile(report, `${name}-source.jpg`)} alt={`Online photo. ${alt}`} />
          {source} <ArrowUpRight size={15} aria-hidden="true" />
        </a>
      </div>
      <figcaption>
        {name === 'well' && (
          <span>“Water in well” by Suhasajgaonkar, <a href="https://creativecommons.org/licenses/by-sa/4.0/">CC BY-SA 4.0</a>. </span>
        )}
        {name === 'pond' && (
          <span>“A farm pond in Valni village, Nagpur” by India Water Portal, <a href="https://creativecommons.org/licenses/by-nc-sa/2.0/">CC BY-NC-SA 2.0</a>.</span>
        )}
        {records.length > 1 && (
          <details>
            <summary>See all {records.length} Bhuvan records for this photo</summary>
            <div>
              {records.map((id) => (
                <a key={id} href={record(id)} target="_blank" rel="noreferrer">{id} <ArrowUpRight size={14} aria-hidden="true" /></a>
              ))}
            </div>
          </details>
        )}
      </figcaption>
    </figure>
  );
}

export function Georai({ report }: { report: Report }) {
  return (
    <>
      <Comparison report={report} name="rescue" />
      <p>
        In <a href="https://news.wildlifesos.org/two-leopards-rescued-under-24-hours-in-maharashtra/">February 2022</a>,
        rescuers lowered a cage into a well in Alkuti village in Maharashtra’s Ahmednagar district
        to pull out a leopard. A <a href={report.source}>photograph of the rescue</a> now appears
        in the completion records for two wells in Pandhrwadi, in Beed district.
      </p>
      <p>
        Work on the <a href={record(230076598)}>first well</a> began on 8 March 2023 and on the{' '}
        <a href={record(230076666)}>second</a> on 2 February 2024, according to the government’s
        Bhuvan portal. Both records list two completion photos. All four files are identical.
      </p>
      <p>
        The two wells are among 44 works in Georai block that a{' '}
        <a href={reportFile(report, report.pdf)}>28 December review</a> linked to photographs
        available online. The works fall under the Mahatma Gandhi National Rural Employment
        Guarantee Act (MGNREGA). Their records list <strong>₹69.66 lakh in expenditure</strong>.
        The photographs alone cannot establish a financial loss or whether crews completed the work.
      </p>

      <h2>One well, nine records</h2>
      <p>
        On 13 April 2017, a Wikimedia Commons contributor uploaded{' '}
        <a href={comparisons.well.url}>“Water in well”</a>. The image appears in nine well
        records across Kolher, Pandhrwadi and Savleshwar. The earliest of those works began in 2021.
      </p>
      <Comparison report={report} name="well" />
      <p>
        Compare the first completion photo for <a href={record(230077504)}>Savleshwar</a> with the
        second for <a href={record(230095405)}>Kolher</a>. The two files are identical, though the
        review puts the mapped sites about 10.8 km apart.
      </p>

      <h2>A farm pond in another district</h2>
      <p>
        India Water Portal <a href={comparisons.pond.url}>posted this photograph</a> of a farm pond
        in Valni village, Nagpur district, in December 2012. More than six years later, work began
        on a pond in Manairwadi in Beed. Its <a href={record(230076572)}>Bhuvan record</a> lists
        1 August 2025 as the completion date and shows the Valni photograph twice.
      </p>
      <Comparison report={report} name="pond" />

      <h2>Stock photos in cattle shed records</h2>
      <p>
        In Kolher and Savleshwar, 12 records match <a href={comparisons.adobe.url}>one Adobe Stock
        image</a>. Ten show the shed in the first photo. Two show it only in the second.
      </p>
      <Comparison report={report} name="adobe" />
      <p>
        A different shed, with blue pillars and a long feeding trough, appears in both photographs
        for seven works in the same two villages. All 14 images match a{' '}
        <a href={comparisons.shutterstock.url}>Shutterstock preview</a>.
      </p>
      <Comparison report={report} name="shutterstock" />
      <p>
        A third image appears 30 times across 16 works in six gram panchayats. The Internet Archive
        saved a copy of this <a href={comparisons.odishavet.url}>OdishaVet photograph</a> on 26 June 2023.
      </p>
      <Comparison report={report} name="odishavet" />

      <h2>How we counted the works</h2>
      <p>
        The six comparisons list 47 matches. Two records each contain two different matching
        images. Another two records, <a href={record(230095302)}>230095302</a> and{' '}
        <a href={record(230095337)}>230095337</a>, share a work code. Counting each work code once
        leaves 44 works with recorded expenditure of ₹69,65,572.24.
      </p>
      <p>
        The comparison cannot explain how the images entered the records. An upload or record-linking
        error could account for a mismatch. Checking the original site photographs, measurement books
        and payment records against the works on the ground would help resolve those questions.
      </p>
      <p className="report-note">
        The <a href={reportFile(report, report.pdf)}>six-page report</a> pairs each completion
        photo with its online source and lists the matching Bhuvan records. The images above come
        from that report, dated 28 December 2026.
      </p>
    </>
  );
}
