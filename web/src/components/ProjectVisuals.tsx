import { Suspense, lazy } from 'react';
import type { ProjectVisualSummary } from '../types';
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
  return (
    <Suspense fallback={<VisualizerFallback label="Loading progress overview…" />}>
      <LazyProjectProgressWidget {...props} />
    </Suspense>
  );
}

export function ProjectResultsVisualizer({
  mission,
  visualSummary,
  findings,
  onSelectFinding,
  onFilterTasks,
}: ProjectResultsVisualizerProps) {
  const code = (visualSummary?.methodology_code || mission.methodology_code || '').toUpperCase();

  let content;
  if (code === 'W1') {
    content = <LazyWebsiteAuditVisualizer mission={mission} visualSummary={visualSummary} />;
  } else if (code === 'UB1') {
    content = (
      <LazyUnionBudgetVisualizer
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'OR1') {
    content = (
      <LazyOneRoadTwoBillsVisualizer
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P5') {
    content = (
      <LazyOneTeacherFiveGradesVisualizer
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P6') {
    content = (
      <LazyParliamentsToDoListVisualizer
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P7') {
    content = (
      <LazyOnlyOneBidVisualiser
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P8') {
    content = (
      <LazySovereignLiesVisualiser
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P9') {
    content = (
      <LazyAuditingGovernmentExamsVisualiser
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P10') {
    content = (
      <LazyInnocentButLockedUpVisualiser
        mission={mission}
        visualSummary={visualSummary}
        onSelectFinding={onSelectFinding}
        onFilterTasks={onFilterTasks}
      />
    );
  } else if (code === 'P1' || code === 'M5') {
    content = (
      <LazyBudgetAuditVisualizer
        mission={mission}
        visualSummary={visualSummary}
        findings={findings}
        onSelectFinding={onSelectFinding}
      />
    );
  } else {
    content = (
      <LazySourceDiscoveryVisualizer
        mission={mission}
        visualSummary={visualSummary}
        findings={findings}
        onSelectFinding={onSelectFinding}
      />
    );
  }

  return <Suspense fallback={<VisualizerFallback />}>{content}</Suspense>;
}
