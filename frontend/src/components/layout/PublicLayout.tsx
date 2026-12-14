import { useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { LogOut, Menu, Scale, ShieldCheck, X } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useAuth } from '@/contexts/AuthContext';
import { cn } from '@/lib/utils';

interface PublicLayoutProps {
  children: React.ReactNode;
}

const PUBLIC_LINKS = [
  { to: '/', label: 'Dispatch' },
  { to: '/workspace', label: 'Detection Desk' },
  { to: '/dashboard', label: 'Control Room' },
  { to: '/community', label: 'Community Ledger' },
  { to: '/privacy', label: 'Privacy & Security' },
  { to: '/about', label: 'About' },
];

export function PublicLayout({ children }: PublicLayoutProps) {
  const [mobileOpen, setMobileOpen] = useState(false);
  const { user, signOut } = useAuth();
  const navigate = useNavigate();

  async function handleSignOut() {
    await signOut();
    setMobileOpen(false);
    navigate('/');
  }

  return (
    <div className="flex min-h-screen flex-col">
      {/* Top Archival Dispatch Bar */}
      <div className="border-b border-olive-dark bg-olive px-4 py-1.5 text-parchment">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-2 font-mono text-[11px] uppercase tracking-widest">
          <span>JobGuard // Bureau of Employment Fraud &amp; Recruitment Intelligence</span>
          <span className="hidden sm:inline text-brass-light">
            Evidence-First Fraud Verification Platform
          </span>
        </div>
      </div>

      {/* Main Header */}
      <header className="sticky top-0 z-30 border-b border-rule-strong bg-parchment/95 backdrop-blur-sm">
        <div className="mx-auto flex max-w-6xl items-center justify-between gap-4 px-4 py-3.5 sm:px-6">
          <Link to="/" className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-dossier border-2 border-olive bg-parchment-ivory shadow-sm">
              <Scale className="h-5 w-5 text-olive" />
            </div>
            <div>
              <span className="block font-serif text-xl font-extrabold leading-none tracking-tight text-ink">
                JOBGUARD
              </span>
              <span className="typewriter-label text-[10px]">Investigative Bureau</span>
            </div>
          </Link>

          <nav className="hidden items-center gap-1 lg:flex" aria-label="Public navigation">
            {PUBLIC_LINKS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.to === '/'}
                className={({ isActive }) =>
                  cn(
                    'rounded-dossier px-3 py-1.5 font-sans text-sm font-medium transition-colors',
                    isActive
                      ? 'bg-olive text-parchment'
                      : 'text-ink-secondary hover:bg-parchment-deep hover:text-ink'
                  )
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>

          <div className="hidden items-center gap-2 lg:flex">
            {user ? (
              <>
                <Link to="/dashboard">
                  <Button variant="primary" size="sm">
                    Open Control Room
                  </Button>
                </Link>
                <Button variant="outline" size="sm" onClick={handleSignOut}>
                  <LogOut className="h-3.5 w-3.5" />
                  Sign Out
                </Button>
              </>
            ) : (
              <>
                <Link to="/login">
                  <Button variant="outline" size="sm">
                    Sign In
                  </Button>
                </Link>
                <Link to="/register">
                  <Button variant="primary" size="sm">
                    Enroll Investigator
                  </Button>
                </Link>
              </>
            )}
          </div>

          <button
            type="button"
            onClick={() => setMobileOpen((prev) => !prev)}
            className="inline-flex h-9 w-9 items-center justify-center rounded-dossier border border-rule-strong bg-parchment-ivory text-ink lg:hidden"
            aria-label="Toggle navigation menu"
          >
            {mobileOpen ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
          </button>
        </div>

        {mobileOpen && (
          <div className="border-t border-rule bg-parchment-deep px-4 py-4 lg:hidden">
            <nav className="flex flex-col gap-1.5">
              {PUBLIC_LINKS.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === '/'}
                  onClick={() => setMobileOpen(false)}
                  className={({ isActive }) =>
                    cn(
                      'rounded-dossier px-3 py-2 font-sans text-sm font-medium',
                      isActive ? 'bg-olive text-parchment' : 'text-ink hover:bg-parchment'
                    )
                  }
                >
                  {item.label}
                </NavLink>
              ))}
              <div className="mt-2 flex gap-2 border-t border-rule pt-3">
                {user ? (
                  <>
                    <Link to="/dashboard" className="flex-1" onClick={() => setMobileOpen(false)}>
                      <Button variant="primary" size="sm" className="w-full">
                        Control Room
                      </Button>
                    </Link>
                    <Button variant="outline" size="sm" className="flex-1" onClick={handleSignOut}>
                      Sign Out
                    </Button>
                  </>
                ) : (
                  <>
                    <Link to="/login" className="flex-1" onClick={() => setMobileOpen(false)}>
                      <Button variant="outline" size="sm" className="w-full">
                        Sign In
                      </Button>
                    </Link>
                    <Link to="/register" className="flex-1" onClick={() => setMobileOpen(false)}>
                      <Button variant="primary" size="sm" className="w-full">
                        Register
                      </Button>
                    </Link>
                  </>
                )}
              </div>
            </nav>
          </div>
        )}
      </header>

      <main className="flex-1">{children}</main>

      {/* Archival Footer */}
      <footer className="mt-16 border-t-2 border-ink bg-parchment-deep/80">
        <div className="mx-auto max-w-6xl px-4 py-10 sm:px-6">
          <div className="grid gap-8 md:grid-cols-4">
            <div className="md:col-span-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-forest" />
                <span className="font-serif text-lg font-bold text-ink">
                  JobGuard Investigative Bureau
                </span>
              </div>
              <p className="mt-2 max-w-md font-sans text-sm leading-relaxed text-ink-secondary">
                An independent fraud-detection platform combining rule-based heuristics,
                contextual AI assessment, and external verification APIs. Never claims verification
                without inspectable evidence.
              </p>
            </div>

            <div>
              <h3 className="typewriter-label font-semibold text-ink">Case Desks</h3>
              <ul className="mt-2.5 space-y-1.5 font-sans text-sm text-ink-secondary">
                <li>
                  <Link to="/workspace" className="hover:text-ink hover:underline">
                    Detection Workspace
                  </Link>
                </li>
                <li>
                  <Link to="/dashboard" className="hover:text-ink hover:underline">
                    Control Room Dashboard
                  </Link>
                </li>
                <li>
                  <Link to="/demo-dossier" className="hover:text-ink hover:underline">
                    Sample Demo Dossier
                  </Link>
                </li>
                <li>
                  <Link to="/community" className="hover:text-ink hover:underline">
                    Community Scam Reports
                  </Link>
                </li>
              </ul>
            </div>

            <div>
              <h3 className="typewriter-label font-semibold text-ink">Bureau Governance</h3>
              <ul className="mt-2.5 space-y-1.5 font-sans text-sm text-ink-secondary">
                <li>
                  <Link to="/privacy" className="hover:text-ink hover:underline">
                    Privacy &amp; Security
                  </Link>
                </li>
                <li>
                  <Link to="/about" className="hover:text-ink hover:underline">
                    About &amp; Methodology
                  </Link>
                </li>
                <li>
                  <Link to="/settings" className="hover:text-ink hover:underline">
                    Account Settings
                  </Link>
                </li>
                <li>
                  <Link to="/design-system" className="hover:text-ink hover:underline">
                    Design System Tokens
                  </Link>
                </li>
              </ul>
            </div>
          </div>

          <div className="bureau-rule mt-8 flex flex-wrap items-center justify-between gap-2 pt-5 font-mono text-[11px] text-ink-muted">
            <span>JOBGUARD BUREAU // INDEPENDENT BUILD (PHASE 3 SUPABASE INTEGRATION)</span>
            <span>RLS ISOLATED • PRIVATE STORAGE • NO SECRET KEYS IN CLIENT</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
