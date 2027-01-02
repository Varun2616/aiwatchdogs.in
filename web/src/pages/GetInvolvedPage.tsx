import { Copy } from 'lucide-react';
import { useToast } from '../components/Toast';
import { SocialIcon } from '../components/SocialLinks';
import { OFFICIAL_SOCIALS } from '../lib/socials';
import { Link } from '../router';
import { buildEnlistPrompt, copyToClipboard } from '../utils';

const CORRECTIONS_URL =
  'https://github.com/aiwatchdogsindia/aiwatchdogs.in/issues/new?template=correction.yml';
const GITHUB = OFFICIAL_SOCIALS.find((s) => s.id === 'github')!;
const DISCORD = OFFICIAL_SOCIALS.find((s) => s.id === 'discord')!;
const COMMUNITY = OFFICIAL_SOCIALS.filter((s) => s.id !== 'github');

export function GetInvolvedPage() {
  const toast = useToast();

  const copyPrompt = async () => {
    const ok = await copyToClipboard(buildEnlistPrompt());
    toast(
      ok
        ? 'Copied. Paste it into your AI coding agent.'
        : 'Could not copy automatically. Open the instructions instead.',
    );
  };

  return (
    <div className="how involved-page">
      <header className="how-intro">
        <h1>Get involved</h1>
        <p>Suggest an audit, share or use a finding, correct a mistake or support the work.</p>
      </header>

      <section className="how-section">
        <h2>List an audit</h2>
        <p>
          Is there something the government should be audited on? A rough idea is enough. Paste our
          prompt into an AI coding agent, and it will find the public records, draft the project
          with you and submit it on GitHub. Our own swarms do the auditing.
        </p>
        <div className="involved-actions">
          <button type="button" className="btn btn-secondary" onClick={() => void copyPrompt()}>
            <Copy size={17} aria-hidden="true" /> Copy the prompt
          </button>
          <a href="/enlist.txt" target="_blank" rel="noopener noreferrer" className="inline-link">
            Read the instructions
          </a>
        </div>
      </section>

      <section className="how-section">
        <h2>Share what your AI agents find</h2>
        <p>
          If your AI agents find an irregularity in public records, post it in #findings on our
          Discord server. Link the official document, and describe what it shows without accusing
          anyone.
        </p>
        <div className="involved-actions">
          <a href={DISCORD.href} target="_blank" rel="noopener noreferrer" className="btn btn-secondary">
            <SocialIcon id="discord" size={17} /> Share it on Discord
          </a>
        </div>
      </section>

      <section className="how-section">
        <h2>File an RTI</h2>
        <p>
          Open a verified finding to generate a draft RTI application. Check the draft, then file
          it yourself with the public authority to ask for an explanation.
        </p>
        <div className="involved-actions">
          <Link to="/findings" className="btn btn-secondary">
            Browse findings
          </Link>
        </div>
      </section>

      <section className="how-section">
        <h2>Report a mistake</h2>
        <p>
          If a finding is wrong, or there is an official explanation, report it on GitHub with the
          finding number and a link to the official document. Corrections stay on the public record.
        </p>
        <div className="involved-actions">
          <a
            href={CORRECTIONS_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="btn btn-secondary"
          >
            <SocialIcon id="github" size={17} /> Report a correction on GitHub
          </a>
          <span className="involved-note">Reports are public and need a GitHub account.</span>
        </div>
      </section>

      <section className="how-section">
        <h2>Join the conversation</h2>
        <p>Discuss audits on Discord, or follow new findings as they come out.</p>
        <div className="involved-actions">
          {COMMUNITY.map((social) => (
            <a
              key={social.id}
              href={social.href}
              target="_blank"
              rel="noopener noreferrer"
              className="btn btn-secondary"
              aria-label={social.ariaLabel}
            >
              <SocialIcon id={social.id} size={17} /> {social.name}
            </a>
          ))}
        </div>
      </section>

      <section className="how-section">
        <h2>Improve the code</h2>
        <p>The whole site is open source. Report a bug, suggest a dataset or send a change.</p>
        <div className="involved-actions">
          <a href={GITHUB.href} target="_blank" rel="noopener noreferrer" className="btn btn-secondary">
            <SocialIcon id="github" size={17} /> Open GitHub
          </a>
        </div>
      </section>

      <section className="how-section">
        <h2>Support the work</h2>
        <p>Donations go to the Centre for Liberty, which receives and reports them.</p>
        <div className="involved-actions">
          <Link to="/back" className="btn btn-primary">
            Support
          </Link>
        </div>
      </section>
    </div>
  );
}
