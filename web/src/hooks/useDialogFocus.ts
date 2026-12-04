import { useEffect, useRef, type RefObject } from 'react';

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'details > summary:first-of-type',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(', ');

// Tracks currently open dialogs in stacking order so only the topmost dialog handles Escape/Tab
// and lower dialogs never steal focus away from a newer dialog still on top.
const dialogStack: symbol[] = [];
const dialogPanels = new Map<symbol, RefObject<HTMLElement | null>>();

function hasHiddenOrInertAncestor(el: HTMLElement): boolean {
  let cur: HTMLElement | null = el;
  while (cur) {
    if (
      cur.hasAttribute('hidden') ||
      cur.hasAttribute('inert') ||
      Boolean((cur as HTMLElement & { inert?: boolean }).inert) ||
      cur.getAttribute('aria-hidden') === 'true'
    ) {
      return true;
    }
    cur = cur.parentElement;
  }
  return false;
}

function isElementVisibleForFocus(el: HTMLElement): boolean {
  if (el.hasAttribute('disabled') || hasHiddenOrInertAncestor(el)) {
    return false;
  }
  if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
    const style = window.getComputedStyle(el);
    if (
      style.display === 'none' ||
      style.visibility === 'hidden' ||
      style.visibility === 'collapse'
    ) {
      return false;
    }
    // `position: fixed` elements have `offsetParent === null` in browsers even when visible.
    if (style.position === 'fixed') return true;
  }
  return el.offsetParent !== null;
}

export function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter(
    isElementVisibleForFocus,
  );
}

/**
 * Accessible dialog focus manager:
 * - Captures previously focused trigger element when opened
 * - Moves initial focus inside the dialog panel
 * - Traps Tab / Shift+Tab within the dialog
 * - Closes only the topmost open dialog on Escape
 * - Restores focus to the invoking trigger element on close without stealing focus from another open dialog
 */
export function useDialogFocus(
  open: boolean,
  panelRef: RefObject<HTMLElement | null>,
  onClose: () => void,
): void {
  const previousFocusRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  useEffect(() => {
    if (!open) return;

    const dialogId = Symbol('dialog');
    dialogStack.push(dialogId);
    dialogPanels.set(dialogId, panelRef);

    const active = document.activeElement;
    previousFocusRef.current = active instanceof HTMLElement ? active : null;

    const rafId = window.requestAnimationFrame(() => {
      if (dialogStack[dialogStack.length - 1] !== dialogId) return;
      const panel = panelRef.current;
      if (!panel) return;
      if (!panel.contains(document.activeElement)) {
        const focusables = getFocusableElements(panel);
        if (focusables.length > 0) {
          focusables[0].focus();
        } else {
          panel.focus();
        }
      }
    });

    const handleKeyDown = (e: KeyboardEvent) => {
      if (dialogStack[dialogStack.length - 1] !== dialogId) return;

      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        e.stopImmediatePropagation();
        onCloseRef.current();
        return;
      }

      if (e.key !== 'Tab') return;
      const panel = panelRef.current;
      if (!panel) return;

      const focusables = getFocusableElements(panel);
      if (focusables.length === 0) {
        e.preventDefault();
        panel.focus();
        return;
      }

      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      const current = document.activeElement;

      if (e.shiftKey) {
        if (current === first || !panel.contains(current)) {
          e.preventDefault();
          last.focus();
        }
      } else {
        if (current === last || !panel.contains(current)) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', handleKeyDown, true);

    return () => {
      const idx = dialogStack.indexOf(dialogId);
      const wasTopmost = idx === dialogStack.length - 1;
      if (idx !== -1) dialogStack.splice(idx, 1);
      dialogPanels.delete(dialogId);
      window.cancelAnimationFrame(rafId);
      document.removeEventListener('keydown', handleKeyDown, true);
      const prev = previousFocusRef.current;
      previousFocusRef.current = null;
      if (prev && prev.isConnected) {
        window.requestAnimationFrame(() => {
          const topRemaining = dialogStack[dialogStack.length - 1];
          // Never steal focus away from another dialog that is still open on top of us.
          if (topRemaining) {
            const topPanel = dialogPanels.get(topRemaining)?.current;
            if (!wasTopmost || (topPanel && !topPanel.contains(prev))) {
              return;
            }
          }
          try {
            prev.focus();
          } catch {
            // ignore focus restoration errors if element became unfocusable
          }
        });
      }
    };
  }, [open, panelRef]);
}
