import React, { useId, useRef } from 'react';
import { useDialogFocus } from '../hooks/useDialogFocus';

interface ErrorBoundaryOverlayProps {
  target: string;
  hasDismiss: boolean;
  onRetry: () => void;
  onDismiss: () => void;
  onReload: () => void;
}

function ErrorBoundaryOverlayDialog({
  target,
  hasDismiss,
  onRetry,
  onDismiss,
  onReload,
}: ErrorBoundaryOverlayProps) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const titleId = useId();
  useDialogFocus(true, dialogRef, hasDismiss ? onDismiss : () => {});

  return (
    <div
      className="overlay-backdrop centered"
      onClick={(e) => {
        if (e.target === e.currentTarget && hasDismiss) {
          onDismiss();
        }
      }}
    >
      <div
        ref={dialogRef}
        className="card card-pad"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        style={{
          maxWidth: 480,
          width: '100%',
          borderLeft: '3px solid var(--red)',
          boxShadow: 'var(--shadow-pop)',
        }}
      >
        <div className="section-kicker" style={{ color: 'var(--red)', marginBottom: 6 }}>
          AI Watchdogs India
        </div>
        <h2
          id={titleId}
          className="font-serif"
          style={{ margin: '0 0 8px', fontSize: 20, lineHeight: 1.3 }}
        >
          Something went wrong while rendering {target}
        </h2>
        <p style={{ margin: '0 0 14px', fontSize: 14, lineHeight: 1.55, color: 'var(--ink-2)' }}>
          The rest of the page is unaffected. Try rendering {target} again
          {hasDismiss ? ', close this dialog,' : ''} or reload the page.
        </p>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
          <button type="button" className="btn btn-primary btn-sm" onClick={onRetry}>
            Try again
          </button>
          {hasDismiss && (
            <button type="button" className="btn btn-secondary btn-sm" onClick={onDismiss}>
              Close
            </button>
          )}
          <button type="button" className="btn btn-ghost btn-sm" onClick={onReload}>
            Reload page
          </button>
        </div>
      </div>
    </div>
  );
}

interface ErrorBoundaryProps {
  children: React.ReactNode;
  /** Resets error state automatically when this key changes (e.g. route pathname or mission slug). */
  resetKey?: string | number | null;
  /** Compact inline fallback for route/visualiser isolation without taking over the full viewport. */
  inline?: boolean;
  /** Centered modal overlay fallback for crashed drawers/modals so they stay visible and dismissible. */
  overlay?: boolean;
  /** Contextual noun phrase shown in fallback copy (e.g. "this view", "the finding dossier"). */
  label?: string;
  /** Optional dismiss handler (e.g. close a crashed drawer/modal) that also resets error state. */
  onDismiss?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
}

export class ErrorBoundary extends React.Component<ErrorBoundaryProps, ErrorBoundaryState> {
  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError(): ErrorBoundaryState {
    return { hasError: true };
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps): void {
    if (this.state.hasError && prevProps.resetKey !== this.props.resetKey) {
      this.setState({ hasError: false });
    }
  }

  componentDidCatch(error: Error, info: React.ErrorInfo): void {
    if (import.meta.env.DEV) {
      console.error('Unhandled UI error caught by ErrorBoundary:', error, info.componentStack);
    }
  }

  handleRetry = (): void => {
    this.setState({ hasError: false });
  };

  handleDismiss = (): void => {
    this.setState({ hasError: false });
    this.props.onDismiss?.();
  };

  handleReload = (): void => {
    window.location.reload();
  };

  handleHome = (): void => {
    window.location.assign('/');
  };

  render(): React.ReactNode {
    if (!this.state.hasError) {
      return this.props.children;
    }

    if (this.props.overlay) {
      const target = this.props.label?.trim() || 'this dialog';
      return (
        <ErrorBoundaryOverlayDialog
          target={target}
          hasDismiss={Boolean(this.props.onDismiss)}
          onRetry={this.handleRetry}
          onDismiss={this.handleDismiss}
          onReload={this.handleReload}
        />
      );
    }

    if (this.props.inline) {
      const target = this.props.label?.trim() || 'this section';
      return (
        <div
          className="card card-pad"
          role="alert"
          style={{
            margin: '16px 0',
            borderLeft: '3px solid var(--red)',
          }}
        >
          <div className="section-kicker" style={{ color: 'var(--red)', marginBottom: 6 }}>
            AI Watchdogs India
          </div>
          <h2 className="font-serif" style={{ margin: '0 0 8px', fontSize: 20, lineHeight: 1.3 }}>
            Something went wrong while rendering {target}
          </h2>
          <p style={{ margin: '0 0 14px', fontSize: 14, lineHeight: 1.55, color: 'var(--ink-2)' }}>
            The rest of the page is unaffected. Try rendering {target} again
            {this.props.onDismiss ? ', dismiss this panel,' : ''} or reload the page.
          </p>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <button type="button" className="btn btn-primary btn-sm" onClick={this.handleRetry}>
              Try again
            </button>
            {this.props.onDismiss && (
              <button type="button" className="btn btn-secondary btn-sm" onClick={this.handleDismiss}>
                Close
              </button>
            )}
            <button type="button" className="btn btn-secondary btn-sm" onClick={this.handleReload}>
              Reload page
            </button>
          </div>
        </div>
      );
    }

    return (
      <div
        style={{
          minHeight: '100vh',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          backgroundColor: 'var(--paper)',
          color: 'var(--ink)',
          padding: 24,
        }}
      >
        <div
          className="card card-pad"
          role="alert"
          style={{
            maxWidth: 520,
            width: '100%',
            borderLeft: '3px solid var(--red)',
          }}
        >
          <div className="section-kicker" style={{ color: 'var(--red)', marginBottom: 6 }}>
            AI Watchdogs India
          </div>
          <h1 className="font-serif" style={{ margin: '0 0 10px', fontSize: 26, lineHeight: 1.25 }}>
            Something went wrong while rendering this view
          </h1>
          <p style={{ margin: '0 0 18px', fontSize: 14.5, lineHeight: 1.55, color: 'var(--ink-2)' }}>
            An unexpected display error occurred. Reload the page or return to the home view to
            continue inspecting the public audit record.
          </p>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <button type="button" className="btn btn-primary btn-sm" onClick={this.handleReload}>
              Reload page
            </button>
            <button type="button" className="btn btn-secondary btn-sm" onClick={this.handleHome}>
              Return to home
            </button>
          </div>
        </div>
      </div>
    );
  }
}
