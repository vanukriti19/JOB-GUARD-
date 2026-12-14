import { useEffect, useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import {
  Archive,
  Bookmark,
  FileSearch,
  FolderKanban,
  Home,
  Info,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Palette,
  Scale,
  Settings,
  ShieldAlert,
  UserCheck,
  X,
} from 'lucide-react';
import { Button } from '@/components/ui/button';
import { useAuth } from '@/contexts/AuthContext';
import { fetchBackendHealth } from '@/lib/api';
import { cn } from '@/lib/utils';
import type { HealthStatus } from '@/types/bureau';

interface BureauShellProps {
  title: string;
  subtitle?: string;
  sectionCode?: string;
  actions?: React.ReactNode;
  children: React.ReactNode;
}

const NAV_GROUPS = [
  {
    label: 'Control Room',
    items: [
      { to: '/dashboard', label: 'Dashboard', icon: LayoutDashboard },
      { to: '/workspace', label: 'Detection Workspace', icon: FileSearch },
      { to: '/results', label: 'Investigation Results', icon: FolderKanban },
    ],
  },
  {
    label: 'Case Records',
    items: [
      { to: '/archives', label: 'My Case Archives', icon: Archive },
      { to: '/saved', label: 'Saved Reports', icon: Bookmark },
      { to: '/community', label: 'Community Reports', icon: ShieldAlert },
    ],
  },
  {
    label: 'Bureau & Account',
    items: [
      { to: '/settings', label: 'Account Settings', icon: Settings },
      { to: '/privacy', label: 'Privacy & Security', icon: Lock },
      { to: '/about', label: 'About JobGuard', icon: Info },
      { to: '/design-system', label: 'Design System', icon: Palette },
    ],
  },
];

export function BureauShell({
  title,
  subtitle,
  sectionCode = 'DESK // ACTIVE',
  actions,
  children,
}: BureauShellProps) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [health, setHealth] = useState<HealthStatus | null>(null);
  const { user, profile, signOut } = useAuth();
  const navigate = useNavigate();

  useEffect(() => {
    let mounted = true;
    fetchBackendHealth().then((data) => {
      if (mounted) setHealth(data);
    });
    return () => {
      mounted = false;
    };
  }, []);

  async function handleSignOut() {
    await signOut();
    setSidebarOpen(false);
    navigate('/login');
  }

  const identityLabel = profile?.display_name?.trim() || user?.email || 'Guest Visitor';

  const SidebarContent = (
    <div className="flex h-full flex-col bg-olive text-parchment">
      {/* Bureau Crest */}
      <div className="border-b border-parchment/15 px-4 py-4">
        <Link
          to="/"
          onClick={() => setSidebarOpen(false)}
          className="flex items-center gap-2.5"
        >
          <div className="flex h-9 w-9 items-center justify-center rounded-dossier border border-brass bg-olive-dark">
            <Scale className="h-4 w-4 text-brass-light" />
          </div>
          <div>
            <span className="block font-serif text-base font-bold tracking-wide text-parchment">
              JOBGUARD
            </span>
            <span className="block font-mono text-[10px] uppercase tracking-widest text-brass-light">
              Case Control Room
            </span>
          </div>
        </Link>
      </div>

      {/* Navigation Groups */}
      <div className="flex-1 space-y-5 overflow-y-auto px-3 py-4">
        {NAV_GROUPS.map((group) => (
          <div key={group.label}>
            <p className="px-2.5 pb-1.5 font-mono text-[10px] font-semibold uppercase tracking-widest text-parchment/55">
              {group.label}
            </p>
            <nav className="space-y-1">
              {group.items.map((item) => {
                const Icon = item.icon;
                return (
                  <NavLink
                    key={item.to}
                    to={item.to}
                    onClick={() => setSidebarOpen(false)}
                    className={({ isActive }) =>
                      cn(
                        'flex items-center gap-2.5 rounded-dossier px-2.5 py-2 font-sans text-sm font-medium transition-colors',
                        isActive
                          ? 'bg-brass text-ink font-semibold shadow-sm'
                          : 'text-parchment/85 hover:bg-olive-muted hover:text-parchment'
                      )
                    }
                  >
                    <Icon className="h-4 w-4 shrink-0" />
                    <span>{item.label}</span>
                  </NavLink>
                );
              })}
            </nav>
          </div>
        ))}
      </div>

      {/* Footer Session / Auth Links */}
      <div className="border-t border-parchment/15 p-3 space-y-2">
        <div className="rounded-dossier border border-parchment/15 bg-olive-dark/70 px-3 py-2">
          <div className="flex items-center gap-2 font-mono text-[10px] uppercase tracking-wider text-brass-light">
            <UserCheck className="h-3.5 w-3.5 shrink-0" />
            <span>{user ? 'Verified Session' : 'Unauthenticated'}</span>
          </div>
          <p className="mt-0.5 truncate font-sans text-xs text-parchment/85" title={identityLabel}>
            {identityLabel}
          </p>
        </div>

        <div className="flex gap-1.5">
          <Link to="/" className="flex-1" onClick={() => setSidebarOpen(false)}>
            <button
              type="button"
              className="flex w-full items-center justify-center gap-1 rounded-dossier border border-parchment/20 px-2 py-1.5 font-mono text-[11px] text-parchment/85 hover:bg-olive-muted"
            >
              <Home className="h-3 w-3" />
              Landing
            </button>
          </Link>
          {user ? (
            <button
              type="button"
              onClick={handleSignOut}
              className="flex flex-1 items-center justify-center gap-1 rounded-dossier border border-parchment/20 px-2 py-1.5 font-mono text-[11px] text-parchment/85 hover:bg-burgundy"
            >
              <LogOut className="h-3 w-3" />
              Sign Out
            </button>
          ) : (
            <Link to="/login" className="flex-1" onClick={() => setSidebarOpen(false)}>
              <button
                type="button"
                className="flex w-full items-center justify-center rounded-dossier border border-parchment/20 px-2 py-1.5 font-mono text-[11px] text-parchment/85 hover:bg-olive-muted"
              >
                Sign In
              </button>
            </Link>
          )}
        </div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-parchment">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 border-r border-olive-dark lg:block">
        <div className="sticky top-0 h-screen">{SidebarContent}</div>
      </aside>

      {/* Mobile Drawer */}
      {sidebarOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-ink/50"
            onClick={() => setSidebarOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative z-10 w-68 max-w-[82vw] shadow-xl">
            <button
              type="button"
              onClick={() => setSidebarOpen(false)}
              className="absolute right-3 top-3 rounded-dossier p-1 text-parchment/80 hover:bg-olive-muted"
              aria-label="Close sidebar"
            >
              <X className="h-5 w-5" />
            </button>
            {SidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Control Bar */}
        <header className="sticky top-0 z-20 border-b border-rule-strong bg-parchment-deep/95 px-4 py-3 backdrop-blur-sm sm:px-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => setSidebarOpen(true)}
                className="inline-flex h-9 w-9 items-center justify-center rounded-dossier border border-rule-strong bg-parchment-ivory text-ink lg:hidden"
                aria-label="Open navigation sidebar"
              >
                <Menu className="h-5 w-5" />
              </button>
              <div>
                <span className="typewriter-label block text-[10px]">{sectionCode}</span>
                <h1 className="font-serif text-xl font-bold leading-tight text-ink sm:text-2xl">
                  {title}
                </h1>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <div className="hidden items-center gap-1.5 rounded-dossier border border-rule-strong bg-parchment-ivory px-2.5 py-1 font-mono text-[11px] sm:inline-flex">
                <span
                  className={cn(
                    'h-2 w-2 rounded-full',
                    health ? 'bg-forest' : 'bg-amberwarn'
                  )}
                />
                <span className="text-ink-secondary">
                  {health ? `API Online (${health.phase})` : 'API Standby (Port 8000)'}
                </span>
              </div>

              {actions}

              <Link to="/workspace">
                <Button variant="primary" size="sm">
                  <FileSearch className="h-3.5 w-3.5" />
                  New Investigation
                </Button>
              </Link>
            </div>
          </div>

          {subtitle && (
            <p className="mt-1.5 font-sans text-sm text-ink-secondary">{subtitle}</p>
          )}
        </header>

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-6xl">{children}</div>
        </main>
      </div>
    </div>
  );
}
