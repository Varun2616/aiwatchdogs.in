import {
  ArrowUpRight,
  CheckCircle2,
  ChevronLeft,
  ChevronRight,
  Download,
  ExternalLink,
  HeartHandshake,
  ShieldCheck,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import type { FormEvent } from 'react';
import { api } from '../api/client';
import { CFL_LINKS } from '../lib/socials';
import { Link } from '../router';
import type { SponsorItem, SponsorsResponse, TreasuryResponse } from '../types';
import { formatDateShort, formatInrExact, safeExternalUrl } from '../utils';

export type TreasurySponsorsMode = 'back' | 'sponsors' | 'ledger';

interface TreasurySponsorsPageProps {
  mode: TreasurySponsorsMode;
  onOpenJoin?: () => void;
}

const LEDGER_PAGE_SIZE = 25;

function formatUsd(amount: number | null | undefined): string {
  if (amount == null || !Number.isFinite(amount)) return '$0';
  return `$${Math.round(amount).toLocaleString('en-US')}`;
}

export function tierLabel(tier: string, explicitLabel?: string): string {
  const custom = (explicitLabel || '').trim();
  if (custom) return custom;
  switch ((tier || '').trim().toLowerCase()) {
    case 'featured':
    case 'headline':
      return 'Featured Compute Sponsor';
    case 'institutional_compute':
      return 'Institutional Compute Sponsor';
    case 'founding_grant':
      return 'Founding Grant';
    case 'patron':
      return 'Patron';
    case 'institutional':
    case 'partner':
      return 'Institutional Backer';
    default:
      return 'Citizen Backer';
  }
}

function SponsorCard({ sponsor }: { sponsor: SponsorItem }) {
  const safeUrl = safeExternalUrl(sponsor.url);
  return (
    <article className="card card-pad-sm" style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: 8, flexWrap: 'wrap' }}>
        <div style={{ fontWeight: 600, fontSize: 15 }}>
          {safeUrl ? (
            <a href={safeUrl} target="_blank" rel="noopener noreferrer" className="inline-link">
              {sponsor.name} <ExternalLink size={11} style={{ display: 'inline', verticalAlign: '-1px' }} aria-hidden="true" />
            </a>
          ) : (
            sponsor.name
          )}
        </div>
        <span className="tag-mono">{tierLabel(sponsor.tier, sponsor.tier_label)}</span>
      </div>

      {sponsor.handle_or_org && (
        <div className="font-mono" style={{ fontSize: 12, color: 'var(--ink-3)' }}>
          {sponsor.handle_or_org}
        </div>
      )}

      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', fontSize: 12.5 }}>
        {sponsor.committed_compute_usd != null && sponsor.committed_compute_usd > 0 && (
          <span className="tag-mono tabular">
            Committed: {formatUsd(sponsor.committed_compute_usd)}
          </span>
        )}
        {sponsor.fulfilled_compute_usd != null && sponsor.fulfilled_compute_usd > 0 && (
          <span className="badge badge-verified tabular">
            Fulfilled: {formatUsd(sponsor.fulfilled_compute_usd)}
          </span>
        )}
        {sponsor.amount_inr > 0 && (
          <span className="tag-mono tabular">Cash: {formatInrExact(sponsor.amount_inr)}</span>
        )}
        {sponsor.in_kind_value_inr > 0 && (
          <span className="tag-mono tabular">
            In-kind compute: {formatInrExact(sponsor.in_kind_value_inr)}
          </span>
        )}
        <span className="tag-mono">{sponsor.status}</span>
      </div>

      {sponsor.compute_credits_desc && (
        <p style={{ margin: 0, fontSize: 13, color: 'var(--ink-2)' }}>{sponsor.compute_credits_desc}</p>
      )}
      {sponsor.message && (
        <p style={{ margin: 0, fontSize: 13, color: 'var(--ink-3)', fontStyle: 'italic' }}>
          “{sponsor.message}”
        </p>
      )}
    </article>
  );
}

export function TreasurySponsorsPage({ mode, onOpenJoin }: TreasurySponsorsPageProps) {
  const [treasury, setTreasury] = useState<TreasuryResponse | null>(null);
  const [sponsors, setSponsors] = useState<SponsorsResponse | null>(null);
  const [ledgerPage, setLedgerPage] = useState(0);
  const [sponsorsLoading, setSponsorsLoading] = useState(true);
  const [ledgerLoading, setLedgerLoading] = useState(true);
  const [treasuryError, setTreasuryError] = useState<string | null>(null);
  const [sponsorsError, setSponsorsError] = useState<string | null>(null);
  const [retryTick, setRetryTick] = useState(0);

  // Sponsor pledge form state
  const [name, setName] = useState('');
  const [handleOrOrg, setHandleOrOrg] = useState('');
  const [amountInr, setAmountInr] = useState('');
  const [inKindInr, setInKindInr] = useState('');
  const [computeDesc, setComputeDesc] = useState('');
  const [websiteUrl, setWebsiteUrl] = useState('');
  const [note, setNote] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [submitSuccess, setSubmitSuccess] = useState<string | null>(null);

  const ledgerSeqRef = useRef(0);
  const sponsorsSeqRef = useRef(0);
  const mountedRef = useRef(true);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const loadTreasuryPage = useCallback(async (pageIdx: number, signal?: AbortSignal) => {
    const seq = ++ledgerSeqRef.current;
    setLedgerLoading(true);
    setTreasuryError(null);
    try {
      const res = await api.getTreasury(
        { limit: LEDGER_PAGE_SIZE, offset: pageIdx * LEDGER_PAGE_SIZE },
        { signal },
      );
      if (seq !== ledgerSeqRef.current || signal?.aborted) return;
      setTreasury(res);
      setTreasuryError(null);
    } catch (err) {
      if (seq !== ledgerSeqRef.current || signal?.aborted) return;
      setTreasuryError(err instanceof Error ? err.message : 'Unable to load open treasury ledger');
    } finally {
      if (seq === ledgerSeqRef.current && !signal?.aborted) {
        setLedgerLoading(false);
      }
    }
  }, []);

  // Load public sponsors independently of ledger pagination so turning ledger pages
  // never blanks KPIs or sponsors or refetches /api/sponsors.
  useEffect(() => {
    const controller = new AbortController();
    const seq = ++sponsorsSeqRef.current;
    setSponsorsLoading(true);
    setSponsorsError(null);
    api.getSponsors({ signal: controller.signal })
      .then((res) => {
        if (seq !== sponsorsSeqRef.current || controller.signal.aborted) return;
        setSponsors(res);
        setSponsorsError(null);
      })
      .catch((err) => {
        if (seq !== sponsorsSeqRef.current || controller.signal.aborted) return;
        setSponsorsError(err instanceof Error ? err.message : 'Unable to load public sponsors');
      })
      .finally(() => {
        if (seq === sponsorsSeqRef.current && !controller.signal.aborted) {
          setSponsorsLoading(false);
        }
      });
    return () => controller.abort();
  }, [retryTick]);

  // Load the requested treasury ledger page through the sequence-guarded helper.
  useEffect(() => {
    const controller = new AbortController();
    void loadTreasuryPage(ledgerPage, controller.signal);
    return () => controller.abort();
  }, [ledgerPage, retryTick, loadTreasuryPage]);

  const handlePledgeSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const trimmedName = name.trim();
    if (!trimmedName) {
      setSubmitError('Please enter your name or organisation.');
      return;
    }
    const parsedCash = amountInr.trim() ? Number(amountInr.trim()) : 0;
    const parsedInKind = inKindInr.trim() ? Number(inKindInr.trim()) : 0;
    if (!Number.isFinite(parsedCash) || parsedCash < 0 || !Number.isFinite(parsedInKind) || parsedInKind < 0) {
      setSubmitError('Amounts must be valid non-negative numbers.');
      return;
    }
    if (parsedCash <= 0 && parsedInKind <= 0 && !computeDesc.trim()) {
      setSubmitError('Specify a cash pledge, an in-kind compute value, or a compute credits description.');
      return;
    }
    const trimmedUrl = websiteUrl.trim();
    const safeUrl = trimmedUrl ? safeExternalUrl(trimmedUrl) : undefined;
    if (trimmedUrl && !safeUrl) {
      setSubmitError('Website URL must be a valid http:// or https:// address.');
      return;
    }

    setSubmitting(true);
    setSubmitError(null);
    setSubmitSuccess(null);
    try {
      await api.submitSponsorPledge({
        name: trimmedName,
        handle_or_org: handleOrOrg.trim() || undefined,
        amount_inr: parsedCash > 0 ? Math.round(parsedCash) : undefined,
        in_kind_value_inr: parsedInKind > 0 ? Math.round(parsedInKind) : undefined,
        compute_credits_desc: computeDesc.trim() || undefined,
        url: safeUrl ?? undefined,
        message: note.trim() || undefined,
      });
      if (!mountedRef.current) return;
      setSubmitSuccess(
        'Pledge recorded as pending verification. It will appear as fulfilled only after receipts or compute credits are reconciled in the open ledger.',
      );
      setName('');
      setHandleOrOrg('');
      setAmountInr('');
      setInKindInr('');
      setComputeDesc('');
      setWebsiteUrl('');
      setNote('');
      setLedgerPage(0);
      setRetryTick((n) => n + 1);
    } catch (err) {
      if (!mountedRef.current) return;
      setSubmitError(err instanceof Error ? err.message : 'Unable to submit sponsor pledge');
    } finally {
      if (mountedRef.current) setSubmitting(false);
    }
  };

  const summary = treasury?.summary;
  const hasSummaryFigures = Boolean(summary || sponsors);
  const hasTreasuryCashSummary = Boolean(summary);
  const summaryInitialLoading = !hasSummaryFigures && (ledgerLoading || sponsorsLoading);
  const cashInitialLoading = !hasTreasuryCashSummary && ledgerLoading;
  const committedInr =
    summary?.committed_compute_inr ??
    sponsors?.committed_compute_inr ??
    sponsors?.unreviewed_in_kind_pledged_inr ??
    0;
  const fulfilledInr =
    summary?.fulfilled_compute_inr ??
    sponsors?.fulfilled_compute_inr ??
    sponsors?.in_kind_compute_inr ??
    0;
  const committedUsd = summary?.committed_compute_usd ?? sponsors?.committed_compute_usd ?? 0;
  const fulfilledUsd = summary?.fulfilled_compute_usd ?? sponsors?.fulfilled_compute_usd ?? 0;
  const showCommittedInr = committedInr > 0 || committedUsd <= 0;
  const showFulfilledInr = fulfilledInr > 0 || fulfilledUsd <= 0;
  const receivedCashInr = summary?.received_cash_inr ?? sponsors?.received_cash_inr ?? 0;
  const pledgedInr = summary?.pledged_inr ?? sponsors?.total_pledged_inr ?? 0;
  const inKindInrTotal = summary?.in_kind_compute_inr ?? sponsors?.in_kind_compute_inr ?? 0;
  const totalOutflowInr = summary?.total_outflow_inr ?? 0;
  const netCashInr = summary?.net_cash_balance_inr ?? 0;

  const entries = treasury?.entries ?? [];
  const ledgerTotal = treasury?.total ?? entries.length;
  const totalLedgerPages = Math.max(1, Math.ceil(ledgerTotal / LEDGER_PAGE_SIZE));
  const hasNextLedgerPage = (ledgerPage + 1) * LEDGER_PAGE_SIZE < ledgerTotal;

  const heading = mode === 'ledger' ? 'Open Treasury Ledger' : 'Compute Sponsors & Backers';
  const subtitle =
    mode === 'ledger'
      ? 'Pledges, compute credits and hub infrastructure costs, line by line. Donations go to the Centre for Liberty, which receives and reports them.'
      : 'Organisations and citizens who fund shared open compute credits and public-record infrastructure — with committed and fulfilled figures tracked separately.';

  const independencePledge =
    treasury?.independence_pledge ||
    sponsors?.independence_pledge ||
    'Sponsors buy compute and keep the hub running. They never pick projects, touch findings, or edit RTIs.';

  const sponsorList = sponsors?.sponsors ?? [];

  const independenceStatement = (
    <div
      className="card card-pad-sm"
      style={{
        display: 'flex',
        alignItems: 'flex-start',
        gap: 10,
      }}
    >
      <ShieldCheck size={16} style={{ color: 'var(--ep-verified-fg)', flexShrink: 0, marginTop: 2 }} aria-hidden="true" />
      <div style={{ fontSize: 13.5, lineHeight: 1.55, color: 'var(--ink-2)' }}>
        <strong>Editorial Independence Firewall:</strong> {independencePledge}
      </div>
    </div>
  );

  const records = (
    <>
      <header className="page-head">
        {mode !== 'back' && (
          <>
            <div className="kicker page-head-kicker">Open funding · Transparency</div>
            <h1 className="page-head-title">{heading}</h1>
            <p className="page-head-lead">{subtitle}</p>
          </>
        )}

        <nav className="filter-bar treasury-tabs" aria-label="Funding sections">
          <div className="treasury-tabs-primary">
            <Link
              to="/back"
              className={`btn btn-xs ${mode === 'back' ? 'btn-primary' : 'btn-ghost'}`}
              aria-current={mode === 'back' ? 'page' : undefined}
            >
              Support
            </Link>
            <Link
              to="/sponsors"
              className={`btn btn-xs ${mode === 'sponsors' ? 'btn-primary' : 'btn-ghost'}`}
              aria-current={mode === 'sponsors' ? 'page' : undefined}
            >
              Sponsors ({sponsors ? sponsorList.length.toLocaleString('en-IN') : '—'})
            </Link>
            <Link
              to="/ledger"
              className={`btn btn-xs ${mode === 'ledger' ? 'btn-primary' : 'btn-ghost'}`}
              aria-current={mode === 'ledger' ? 'page' : undefined}
            >
              Open Ledger ({treasury ? ledgerTotal.toLocaleString('en-IN') : '—'})
            </Link>
          </div>
          <div className="treasury-tabs-exports">
            <a href="/api/treasury?format=json" className="btn btn-xs btn-ghost">
              <Download size={12} aria-hidden="true" />
              <span>Ledger JSON</span>
            </a>
            <a href="/api/treasury?format=csv" className="btn btn-xs btn-ghost">
              <Download size={12} aria-hidden="true" />
              <span>Ledger CSV</span>
            </a>
          </div>
        </nav>

        {mode !== 'back' && independenceStatement}
      </header>

      {(treasuryError || sponsorsError) && (
        <div className="state-banner" role="alert" style={{ marginBottom: 18 }}>
          <div
            className="state-banner-row"
            style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
          >
            <span>
              {treasuryError && sponsorsError
                ? `Could not load live treasury or sponsor records: ${treasuryError}`
                : treasuryError
                  ? `Could not load live treasury figures: ${treasuryError}`
                  : `Could not load live sponsor records: ${sponsorsError}`}
            </span>
            <button
              type="button"
              className="btn btn-secondary btn-xs"
              onClick={() => setRetryTick((n) => n + 1)}
            >
              Retry
            </button>
          </div>
        </div>
      )}

      {/* Summary metrics: committed vs fulfilled strictly separated */}
      <section aria-label="Treasury summary figures" style={{ marginBottom: 24 }}>
        <div className="grid-4" style={{ gap: 12 }}>
          <div className="card card-pad-sm">
            <div className="kicker" style={{ fontSize: 10.5 }}>
              {showCommittedInr ? 'Committed Compute (INR)' : 'Committed Compute (USD)'}
            </div>
            <div className="font-mono tabular" style={{ fontSize: 22, fontWeight: 700, marginTop: 4 }}>
              {summaryInitialLoading
                ? '…'
                : !hasSummaryFigures
                  ? '—'
                  : showCommittedInr
                    ? formatInrExact(committedInr)
                    : formatUsd(committedUsd)}
            </div>
            <div style={{ fontSize: 12, color: 'var(--ink-3)', marginTop: 3 }}>
              Pledged grants not yet fully drawn
              {hasSummaryFigures && showCommittedInr && committedUsd > 0 ? ` · ${formatUsd(committedUsd)}` : ''}
            </div>
          </div>
          <div className="card card-pad-sm">
            <div className="kicker" style={{ fontSize: 10.5 }}>
              {showFulfilledInr ? 'Fulfilled Compute (INR)' : 'Fulfilled Compute (USD)'}
            </div>
            <div className="font-mono tabular" style={{ fontSize: 22, fontWeight: 700, marginTop: 4, color: 'var(--ep-verified-fg)' }}>
              {summaryInitialLoading
                ? '…'
                : !hasSummaryFigures
                  ? '—'
                  : showFulfilledInr
                    ? formatInrExact(fulfilledInr)
                    : formatUsd(fulfilledUsd)}
            </div>
            <div style={{ fontSize: 12, color: 'var(--ink-3)', marginTop: 3 }}>
              Reconciled &amp; delivered credits
              {hasSummaryFigures && showFulfilledInr && fulfilledUsd > 0 ? ` · ${formatUsd(fulfilledUsd)}` : ''}
            </div>
          </div>
          <div className="card card-pad-sm">
            <div className="kicker" style={{ fontSize: 10.5 }}>Cash Received / Pledged</div>
            <div className="font-mono tabular" style={{ fontSize: 19, fontWeight: 700, marginTop: 4 }}>
              {summaryInitialLoading ? '…' : !hasSummaryFigures ? '—' : formatInrExact(receivedCashInr)}
            </div>
            <div style={{ fontSize: 12, color: 'var(--ink-3)', marginTop: 3 }}>
              Pledged: {summaryInitialLoading ? '…' : !hasSummaryFigures ? '—' : formatInrExact(pledgedInr)} · In-kind:{' '}
              {summaryInitialLoading ? '…' : !hasSummaryFigures ? '—' : formatInrExact(inKindInrTotal)}
            </div>
          </div>
          <div className="card card-pad-sm">
            <div className="kicker" style={{ fontSize: 10.5 }}>Net Cash Balance</div>
            <div className="font-mono tabular" style={{ fontSize: 19, fontWeight: 700, marginTop: 4 }}>
              {cashInitialLoading ? '…' : !hasTreasuryCashSummary ? '—' : formatInrExact(netCashInr)}
            </div>
            <div style={{ fontSize: 12, color: 'var(--ink-3)', marginTop: 3 }}>
              Outflows recorded: {cashInitialLoading ? '…' : !hasTreasuryCashSummary ? '—' : formatInrExact(totalOutflowInr)}
            </div>
          </div>
        </div>
      </section>

      {/* Sponsors Section */}
      {(mode === 'sponsors' || mode === 'back') && (
        <section aria-label="Sponsors and backers" style={{ marginBottom: 28 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
            <h2 className="font-serif" style={{ margin: 0, fontSize: 23 }}>
              Public Sponsors &amp; Backers
            </h2>
            {mode === 'sponsors' && onOpenJoin && (
              <button type="button" className="btn btn-secondary btn-xs" onClick={onOpenJoin}>
                Donate Agent Compute Instead
              </button>
            )}
          </div>

          {sponsorsLoading && !sponsors ? (
            <div className="state-banner">Loading sponsor records…</div>
          ) : sponsorsError && !sponsors ? (
            <div className="state-banner" role="alert">
              <div
                className="state-banner-row"
                style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
              >
                <span>Could not load public sponsor entries: {sponsorsError}</span>
                <button
                  type="button"
                  className="btn btn-secondary btn-xs"
                  onClick={() => setRetryTick((n) => n + 1)}
                >
                  Retry
                </button>
              </div>
            </div>
          ) : sponsorList.length === 0 ? (
            <div className="state-banner">
              No public sponsor entries recorded yet. Volunteer contributors currently power the swarm directly with their own coding-agent compute.
            </div>
          ) : (
            <div className="grid-2" style={{ gap: 12 }}>
              {sponsorList.map((s) => (
                <SponsorCard key={s.id} sponsor={s} />
              ))}
            </div>
          )}
        </section>
      )}

      {/* Open Treasury Ledger Table with Pagination */}
      {(mode === 'ledger' || mode === 'back') && (
        <section aria-label="Treasury transaction ledger" style={{ marginBottom: 28 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: 12, flexWrap: 'wrap', marginBottom: 12 }}>
            <h2 className="font-serif" style={{ margin: 0, fontSize: 23 }}>
              Transaction Ledger
            </h2>
            <span className="font-mono tabular" style={{ fontSize: 12.5, color: 'var(--ink-3)' }}>
              {treasury
                ? `${ledgerTotal.toLocaleString('en-IN')} entr${ledgerTotal === 1 ? 'y' : 'ies'}`
                : treasuryError
                  ? 'Unavailable'
                  : 'Loading…'}
            </span>
          </div>

          {(() => {
            const pageMatchesRequested =
              treasury != null && treasury.offset === ledgerPage * LEDGER_PAGE_SIZE;
            if (ledgerLoading) {
              return <div className="state-banner">Loading ledger entries…</div>;
            }
            if (treasuryError && !pageMatchesRequested) {
              return (
                <div className="state-banner" role="alert">
                  <div
                    className="state-banner-row"
                    style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}
                  >
                    <span>Could not load treasury ledger transactions: {treasuryError}</span>
                    <button
                      type="button"
                      className="btn btn-secondary btn-xs"
                      onClick={() => setRetryTick((n) => n + 1)}
                    >
                      Retry
                    </button>
                  </div>
                </div>
              );
            }
            if (!pageMatchesRequested || entries.length === 0) {
              return (
                <div className="state-banner">
                  {ledgerPage > 0
                    ? 'No ledger entries on this page.'
                    : 'No treasury ledger transactions have been recorded yet.'}
                </div>
              );
            }
            return null;
          })()}
          {!ledgerLoading &&
            treasury != null &&
            treasury.offset === ledgerPage * LEDGER_PAGE_SIZE &&
            entries.length > 0 && (
            <div className="table-wrap">
              <table className="ledger-table">
                <thead>
                  <tr>
                    <th scope="col">Date</th>
                    <th scope="col">Counterparty</th>
                    <th scope="col">Category &amp; Description</th>
                    <th scope="col">Status</th>
                    <th scope="col" className="num">Amount (INR)</th>
                  </tr>
                </thead>
                <tbody>
                  {entries.map((entry) => (
                    <tr key={entry.id}>
                      <td className="font-mono tabular" style={{ whiteSpace: 'nowrap' }}>
                        {formatDateShort(entry.entry_date)}
                      </td>
                      <td style={{ fontWeight: 600 }}>{entry.counterparty || '—'}</td>
                      <td>
                        <div style={{ fontSize: 13 }}>{entry.description || entry.entry_type}</div>
                        <div className="font-mono" style={{ fontSize: 11.5, color: 'var(--ink-3)' }}>
                          {[entry.category, entry.compute_credit_units, entry.reconciled_receipt_ref || entry.receipt_ref]
                            .filter(Boolean)
                            .join(' · ')}
                        </div>
                      </td>
                      <td>
                        <span className="tag-mono">{entry.settlement_status}</span>
                        {entry.is_demo_entry && (
                          <span
                            className="badge badge-demo-sample"
                            style={{ marginLeft: 6 }}
                            title="Sample demonstration ledger entry ([SAMPLE DEMO DATA]) — not a live treasury transaction"
                          >
                            Demo / sample
                          </span>
                        )}
                      </td>
                      <td className="num font-mono tabular" style={{ whiteSpace: 'nowrap' }}>
                        {formatInrExact(entry.signed_amount_inr)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {(ledgerTotal > LEDGER_PAGE_SIZE || ledgerPage > 0) && (
            <nav className="pagination-bar" aria-label="Treasury ledger pagination" style={{ marginTop: 14 }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={ledgerPage <= 0 || ledgerLoading}
                onClick={() => setLedgerPage((p) => Math.max(0, p - 1))}
              >
                <ChevronLeft size={14} aria-hidden="true" />
                <span>Previous</span>
              </button>
              <span className="font-mono tabular" style={{ fontSize: 13, color: 'var(--ink-3)' }}>
                Page {ledgerPage + 1} of {totalLedgerPages.toLocaleString('en-IN')}
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                disabled={!hasNextLedgerPage || ledgerLoading}
                onClick={() => setLedgerPage((p) => p + 1)}
              >
                <span>Next</span>
                <ChevronRight size={14} aria-hidden="true" />
              </button>
            </nav>
          )}
        </section>
      )}

      {/* Sponsor Pledge Form & Guidance */}
      {mode === 'sponsors' && (
        <section id="pledge" className="card card-pad" aria-labelledby="sponsor-pledge-heading">
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
            <HeartHandshake size={18} aria-hidden="true" />
            <h2 id="sponsor-pledge-heading" className="font-serif" style={{ margin: 0, fontSize: 22 }}>
              Pledge Compute Credits or Hosting Support
            </h2>
          </div>
          <p style={{ margin: '0 0 14px', fontSize: 14, lineHeight: 1.55, color: 'var(--ink-2)' }}>
            This form records a public pledge without collecting payment.
            Pledges appear as <strong>committed / unverified</strong> until
            receipts or API credits are reconciled in the open ledger. Political parties, electoral
            candidates, and entities under active audit review are ineligible.
          </p>

          {submitSuccess && (
            <div
              className="state-banner"
              role="status"
              style={{
                marginBottom: 14,
                borderColor: 'var(--ep-verified-bd)',
                display: 'flex',
                alignItems: 'center',
                gap: 8,
              }}
            >
              <CheckCircle2 size={15} style={{ color: 'var(--ep-verified-fg)', flexShrink: 0 }} aria-hidden="true" />
              <span>{submitSuccess}</span>
            </div>
          )}

          {submitError && (
            <div
              className="state-banner"
              role="alert"
              style={{ marginBottom: 14, borderColor: 'var(--ep-disputed-bd)', color: 'var(--ep-disputed-fg)' }}
            >
              {submitError}
            </div>
          )}

          <form onSubmit={(e) => void handlePledgeSubmit(e)} style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr)', gap: 12 }}>
            <div className="grid-2" style={{ gap: 12 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                <span>Name or Organisation *</span>
                <input
                  type="text"
                  className="input-field"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  maxLength={120}
                  required
                  placeholder="e.g. Acme Compute Grants or Citizen Name"
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                <span>GitHub Handle / Org (optional)</span>
                <input
                  type="text"
                  className="input-field"
                  value={handleOrOrg}
                  onChange={(e) => setHandleOrOrg(e.target.value)}
                  maxLength={80}
                  placeholder="@handle or organisation"
                />
              </label>
            </div>

            <div className="grid-2" style={{ gap: 12 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                <span>In-Kind Compute Credits Value (INR, optional)</span>
                <input
                  type="number"
                  min={0}
                  step={1}
                  className="input-field"
                  value={inKindInr}
                  onChange={(e) => setInKindInr(e.target.value)}
                  placeholder="0"
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                <span>Cash Hosting Support (INR, optional)</span>
                <input
                  type="number"
                  min={0}
                  step={1}
                  className="input-field"
                  value={amountInr}
                  onChange={(e) => setAmountInr(e.target.value)}
                  placeholder="0"
                />
              </label>
            </div>

            <div className="grid-2" style={{ gap: 12 }}>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                <span>Compute Credits Description (optional)</span>
                <input
                  type="text"
                  className="input-field"
                  value={computeDesc}
                  onChange={(e) => setComputeDesc(e.target.value)}
                  maxLength={160}
                  placeholder="e.g. $500 API credits for open verification nodes"
                />
              </label>
              <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
                <span>Website URL (optional)</span>
                <input
                  type="url"
                  className="input-field"
                  value={websiteUrl}
                  onChange={(e) => setWebsiteUrl(e.target.value)}
                  maxLength={200}
                  placeholder="https://example.org"
                />
              </label>
            </div>

            <label style={{ display: 'flex', flexDirection: 'column', gap: 4, fontSize: 13 }}>
              <span>Public Note (optional)</span>
              <input
                type="text"
                className="input-field"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                maxLength={240}
                placeholder="Short public message for the sponsors wall"
              />
            </label>

            <div>
              <button type="submit" className="btn btn-primary btn-sm" disabled={submitting}>
                {submitting ? 'Submitting pledge…' : 'Record Public Pledge'}
              </button>
            </div>
          </form>
        </section>
      )}
    </>
  );

  return (
    <div className="container treasury-page">
      {mode === 'back' ? (
        <>
          <header className="support-hero">
            <div>
              <p className="kicker">
                A <Link to={CFL_LINKS.home} target="_blank" className="inline-link">Centre for Liberty</Link> project
              </p>
              <h1 className="page-head-title">Support AI Watchdogs India</h1>
              <Link to={CFL_LINKS.donate} target="_blank" className="btn btn-primary">
                Donate to the Centre for Liberty <ArrowUpRight size={18} aria-hidden="true" />
              </Link>
              <p className="support-reference">
                Please include your name (or email) and “AI Watchdogs” in the transfer reference so
                we can record your contribution correctly towards the AI Watchdogs India project.
                The Centre for Liberty receives and reports donations.
              </p>
            </div>
            <img src="/cfl-donate.png" width="185" height="185" alt="Scan to open the Centre for Liberty donation page" />
          </header>
          <div className="support-independence">{independenceStatement}</div>
          <details className="funding-records">
            <summary>View sponsors and the public ledger</summary>
            {records}
          </details>
        </>
      ) : records}
    </div>
  );
}
