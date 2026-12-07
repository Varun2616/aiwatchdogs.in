import React from 'react';

interface ErrorBoundaryProps {
  children: React.ReactNode;
  /** Resets error state automatically when this key changes (e.g. route pathname or mission slug). */
  resetKey?: string | number | null;
  /** Compact inline fallback for route/drawer/visualiser isolation without taking over the full viewport. */
  inline?: boolean;
  /** Contextual label shown in inline fallback headings (e.g. "visualiser", "dossier"). */
  label?: string;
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

    if (this.props.inline) {
      const target = this.props.label ? `this ${this.props.label}` : 'this section';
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
            The rest of the page is unaffected. Try rendering {target} again or reload the page.
          </p>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
            <button type="button" className="btn btn-primary btn-sm" onClick={this.handleRetry}>
              Try again
            </button>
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
