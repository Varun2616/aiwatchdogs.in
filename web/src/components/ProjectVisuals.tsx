import { Suspense, lazy } from 'react';
import '../styles/finding-badges.css';
import '../styles/projects.css';
import type { ProjectVisualSummary } from '../types';
import { ErrorBoundary } from './ErrorBoundary';
import type {
  CompactProgressBarProps,
  ProjectProgressWidgetProps,
  ProjectResultsVisualizerProps,
} from './visuals/shared';

export type {
  ProjectVisualSummary,
  CompactProgressBarProps,
  ProjectProgressWidgetProps,
  ProjectResultsVisualizerProps,
};

export { CompactProgressBar } from './visuals/CompactProgressBar';

const LazyProjectProgressWidget = lazy(() => import('./visuals/ProjectProgressWidget'));
const LazySourceDiscoveryVisualizer = lazy(() => import('./visuals/SourceDiscoveryVisualizer'));
const LazyBudgetAuditVisualizer = lazy(() => import('./visuals/BudgetAuditVisualizer'));
const LazyWebsiteAuditVisualizer = lazy(() => import('./visuals/WebsiteAuditVisualizer'));
const LazyUnionBudgetVisualizer = lazy(() => import('./visuals/UnionBudgetVisualizer'));
const LazyOneRoadTwoBillsVisualizer = lazy(() => import('./visuals/OneRoadTwoBillsVisualizer'));
const LazyOneTeacherFiveGradesVisualizer = lazy(
  () => import('./visuals/OneTeacherFiveGradesVisualizer'),
);
const LazyParliamentsToDoListVisualizer = lazy(
  () => import('./visuals/ParliamentsToDoListVisualizer'),
);
const LazyOnlyOneBidVisualiser = lazy(() => import('./visuals/OnlyOneBidVisualiser'));
const LazySovereignLiesVisualiser = lazy(() => import('./visuals/SovereignLiesVisualiser'));
const LazyAuditingGovernmentExamsVisualiser = lazy(
  () => import('./visuals/AuditingGovernmentExamsVisualiser'),
);
const LazyInnocentButLockedUpVisualiser = lazy(
  () => import('./visuals/InnocentButLockedUpVisualiser'),
);

function VisualizerFallback({ label = 'Loading project visualiser…' }: { label?: string }) {
  return (
    <div className="state-banner pv-loading" role="status" aria-live="polite">
      {label}
    </div>
  );
}

export function ProjectProgressWidget(props: ProjectProgressWidgetProps) {
  const slugKey = props.mission?.slug || 'project';
  return (
    <ErrorBoundary key={slugKey} resetKey={slugKey} inline label="the progress widget">
      <Suspense fallback={<VisualizerFallback label="Loading progress overview…" />}>
        <LazyProjectProgressWidget key={slugKey} {...props} />
      </Suspense>
    </ErrorBoundary>
  );
}

export function ProjectResultsVisualizer({
  mission,
  visualSummary,
  findings,
  onSelectFinding,
  onFilterTasks,
}: ProjectResultsVisualizerProps) {
  const code = (visualSummary?.methodology_code || mission.methodology_code || '')
    .trim()
    .toUpperCase();
  const slugKey = mission?.slug || code || 'project';

  let content;
  if (code === 'W1') {
    content = (
      <LazyWebsiteAuditVisualizer
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
      />
    );
  } else if (code === 'UB1') {
    content = (
      <LazyUnionBudgetVisualizer
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'OR1') {
    content = (
      <LazyOneRoadTwoBillsVisualizer
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P5') {
    content = (
      <LazyOneTeacherFiveGradesVisualizer
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P6') {
    content = (
      <LazyParliamentsToDoListVisualizer
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P7') {
    content = (
      <LazyOnlyOneBidVisualiser
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P8') {
    content = (
      <LazySovereignLiesVisualiser
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P9') {
    content = (
      <LazyAuditingGovernmentExamsVisualiser
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P10') {
    content = (
      <LazyInnocentButLockedUpVisualiser
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P1' || code === 'M5') {
    content = (
      <LazyBudgetAuditVisualizer
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        findings={findings}
        onSelectFinding={onSelectFinding}
      />
    );
  } else {
    content = (
      <LazySourceDiscoveryVisualizer
        key={slugKey}
        mission={mission}
        visualSummary={visualSummary}
        findings={findings}
        onSelectFinding={onSelectFinding}
      />
    );
  }

  return (
    <ErrorBoundary key={`${slugKey}:${code}`} resetKey={`${slugKey}:${code}`} inline label="the project visualiser">
      <Suspense fallback={<VisualizerFallback />}>{content}</Suspense>
    </ErrorBoundary>
  );
}
