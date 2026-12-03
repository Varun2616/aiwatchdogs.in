import { Monitor, Moon, Sun } from 'lucide-react';
import { useRef, type KeyboardEvent } from 'react';
import { setThemePreference, useThemePreference, type ThemePreference } from '../lib/theme';

export const THEME_SWITCHER_OPTIONS: ReadonlyArray<{
  value: ThemePreference;
  label: string;
  Icon: typeof Sun;
}> = [
  { value: 'system', label: 'Match device', Icon: Monitor },
  { value: 'light', label: 'Light', Icon: Sun },
  { value: 'dark', label: 'Dark', Icon: Moon },
];

/** Footer theme picker: match the device, light, or dark. */
export function ThemeSwitcher() {
  const preference = useThemePreference();
  const btnRefs = useRef<Array<HTMLButtonElement | null>>([]);

  const handleKeyDown = (e: KeyboardEvent<HTMLButtonElement>, index: number) => {
    let nextIdx: number | null = null;
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') {
      nextIdx = (index + 1) % THEME_SWITCHER_OPTIONS.length;
    } else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') {
      nextIdx = (index - 1 + THEME_SWITCHER_OPTIONS.length) % THEME_SWITCHER_OPTIONS.length;
    }
    if (nextIdx === null) return;
    e.preventDefault();
    const nextOption = THEME_SWITCHER_OPTIONS[nextIdx];
    setThemePreference(nextOption.value);
    btnRefs.current[nextIdx]?.focus();
  };

  return (
    <div className="theme-switcher" role="radiogroup" aria-label="Theme">
      {THEME_SWITCHER_OPTIONS.map(({ value, label, Icon }, index) => {
        const active = preference === value;
        return (
          <button
            key={value}
            ref={(el) => {
              btnRefs.current[index] = el;
            }}
            type="button"
            role="radio"
            aria-checked={active}
            aria-label={label}
            title={label}
            tabIndex={active ? 0 : -1}
            className={`theme-switcher-option${active ? ' is-active' : ''}`}
            onClick={() => setThemePreference(value)}
            onKeyDown={(e) => handleKeyDown(e, index)}
          >
            <Icon size={14} aria-hidden="true" />
          </button>
        );
      })}
    </div>
  );
}
