import { Columns2, KeyRound, Moon, ShieldCheck, Sun } from 'lucide-react';

export type ActiveTab = 'evaluator' | 'generator' | 'compare';

interface HeaderProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  theme: 'light' | 'dark';
  onToggleTheme: () => void;
}

export function Header({ activeTab, onSelectTab, theme, onToggleTheme }: HeaderProps) {
  return (
    <header className="site-header">
      <div className="header-inner">
        <a
          href="#top"
          className="brand"
          onClick={(e) => {
            e.preventDefault();
            onSelectTab('evaluator');
          }}
        >
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={18} strokeWidth={2.2} />
          </span>
          <span>PassScope</span>
        </a>

        <nav className="nav-tabs" aria-label="Workspace views">
          <button
            id="tab-evaluator"
            type="button"
            className={`nav-tab ${activeTab === 'evaluator' ? 'is-active' : ''}`}
            aria-current={activeTab === 'evaluator' ? 'page' : undefined}
            onClick={() => onSelectTab('evaluator')}
          >
            <ShieldCheck size={15} aria-hidden="true" />
            <span>Evaluator</span>
          </button>
          <button
            id="tab-generator"
            type="button"
            className={`nav-tab ${activeTab === 'generator' ? 'is-active' : ''}`}
            aria-current={activeTab === 'generator' ? 'page' : undefined}
            onClick={() => onSelectTab('generator')}
          >
            <KeyRound size={15} aria-hidden="true" />
            <span>Generator</span>
          </button>
          <button
            id="tab-compare"
            type="button"
            className={`nav-tab ${activeTab === 'compare' ? 'is-active' : ''}`}
            aria-current={activeTab === 'compare' ? 'page' : undefined}
            onClick={() => onSelectTab('compare')}
          >
            <Columns2 size={15} aria-hidden="true" />
            <span>Compare</span>
          </button>
        </nav>

        <div className="header-actions">
          <button
            id="theme-toggle-btn"
            type="button"
            className="icon-btn"
            onClick={onToggleTheme}
            aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            title={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
          >
            {theme === 'dark' ? <Sun size={17} /> : <Moon size={17} />}
          </button>
        </div>
      </div>
    </header>
  );
}
