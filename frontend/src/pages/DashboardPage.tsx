import { useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  Archive,
  Bookmark,
  Briefcase,
  FileSearch,
  FileText,
  Link2,
  Loader2,
  Mail,
  MessageSquareWarning,
  ScanEye,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { BureauShell } from '@/components/layout/BureauShell';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauStamp } from '@/components/bureau/BureauStamp';
import { BureauAlert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { useAuth } from '@/contexts/AuthContext';
import { fetchBackendHealth } from '@/lib/api';
import { fetchUserAnalyses } from '@/lib/bureauService';
import type { VerdictType } from '@/styles/bureau-tokens';
import type { HealthStatus, InvestigationReport } from '@/types/bureau';

const QUICK_DESKS = [
  { type: 'job', label: 'Job Listing', icon: Briefcase },
  { type: 'email', label: 'Email', icon: Mail },
  { type: 'message', label: 'Chat / SMS', icon: MessageSquareWarning },
  { type: 'url', label: 'Suspicious URL', icon: Link2 },
  { type: 'document', label: 'PDF / Letter', icon: FileText },
  { type: 'image', label: 'Screenshot OCR', icon: ScanEye },
];

export function DashboardPage() {
  const { user } = useAuth();
  const [analyses, setAnalyses] = useState<InvestigationReport[]>([]);
  const [loadingCases, setLoadingCases] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | VerdictType>('ALL');
  const [health, setHealth] = useState<HealthStatus | null>(null);

  useEffect(() => {
    let active = true;
    fetchBackendHealth().then((res) => {
      if (active) setHealth(res);
    });

    if (user) {
      setLoadingCases(true);
      setLoadError(null);
      fetchUserAnalyses(user.id)
        .then((rows) => {
          if (active) setAnalyses(rows);
        })
        .catch((err: Error) => {
          if (active) setLoadError(err.message);
        })
        .finally(() => {
          if (active) setLoadingCases(false);
        });
    } else {
      setLoadingCases(false);
    }

    return () => {
      active = false;
    };
  }, [user]);

  const stats = useMemo(() => {
    const total = analyses.length;
    const highRisk = analyses.filter((c) => c.verdict === 'High Risk').length;
    const suspicious = analyses.filter((c) => c.verdict === 'Suspicious').length;
    const saved = analyses.filter((c) => c.saved).length;
    return { total, highRisk, suspicious, saved };
  }, [analyses]);

  const filteredCases = useMemo(() => {
    const q = search.trim().toLowerCase();
    return analyses.filter((item) => {
      const matchesVerdict = verdictFilter === 'ALL' || item.verdict === verdictFilter;
      const matchesQuery =
        !q ||
        item.case_id.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.subject_preview.toLowerCase().includes(q);
      return matchesVerdict && matchesQuery;
    });
  }, [analyses, search, verdictFilter]);

  const savedCases = useMemo(() => analyses.filter((c) => c.saved), [analyses]);

  return (
    <BureauShell
      title="Investigation Control Room"
      subtitle="Central command for your private fraud dossiers, desk telemetry, and case triage."
      sectionCode="CONTROL ROOM // OVERVIEW"
    >
      <div className="space-y-6">
        {loadError && (
          <BureauAlert tone="danger" title="Database Query Notice">
            {loadError}
          </BureauAlert>
        )}

        {/* KPI Ledger Cards */}
        <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <Card>
            <CardContent className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="typewriter-label">Total Investigations</span>
                <Archive className="h-4 w-4 text-olive" />
              </div>
              <p className="font-serif text-3xl font-bold text-ink">{stats.total}</p>
              <Badge variant="neutral">Private Ledger</Badge>
            </CardContent>
          </Card>

          <Card className="border-l-4 border-l-burgundy">
            <CardContent className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="typewriter-label">High-Risk Cases</span>
                <ShieldAlert className="h-4 w-4 text-burgundy" />
              </div>
              <p className="font-serif text-3xl font-bold text-burgundy">{stats.highRisk}</p>
              <Badge variant="burgundy">Flagged Fraud</Badge>
            </CardContent>
          </Card>

          <Card className="border-l-4 border-l-amberwarn">
            <CardContent className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="typewriter-label">Suspicious Cases</span>
                <AlertTriangle className="h-4 w-4 text-amberwarn" />
              </div>
              <p className="font-serif text-3xl font-bold text-amberwarn">{stats.suspicious}</p>
              <Badge variant="brass">Review Needed</Badge>
            </CardContent>
          </Card>

          <Card className="border-l-4 border-l-forest">
            <CardContent className="space-y-1">
              <div className="flex items-center justify-between">
                <span className="typewriter-label">Saved Reports</span>
                <Bookmark className="h-4 w-4 text-forest" />
              </div>
              <p className="font-serif text-3xl font-bold text-forest">{stats.saved}</p>
              <Badge variant="forest">Bookmarked</Badge>
            </CardContent>
          </Card>
        </section>

        {/* Quick Launch Desks + Live API Readiness */}
        <section className="grid gap-6 lg:grid-cols-12">
          <Card className="lg:col-span-8">
            <CardHeader>
              <div className="flex items-center justify-between">
                <CardTitle>Quick-Launch Investigation Desks</CardTitle>
                <Link to="/workspace" className="font-mono text-xs text-olive hover:underline">
                  All 8 Modules -&gt;
                </Link>
              </div>
            </CardHeader>
            <CardContent>
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3">
                {QUICK_DESKS.map((desk) => {
                  const Icon = desk.icon;
                  return (
                    <Link
                      key={desk.type}
                      to={`/workspace?type=${desk.type}`}
                      className="flex items-center gap-2.5 rounded-dossier border border-rule-strong bg-parchment/75 px-3 py-3 transition-colors hover:border-olive hover:bg-parchment-deep"
                    >
                      <Icon className="h-4 w-4 shrink-0 text-olive" />
                      <span className="font-sans text-sm font-medium text-ink">{desk.label}</span>
                    </Link>
                  );
                })}
              </div>
            </CardContent>
          </Card>

          <Card className="lg:col-span-4">
            <CardHeader>
              <CardTitle>Backend Engine Status</CardTitle>
            </CardHeader>
            <CardContent className="space-y-2.5 font-mono text-xs">
              <div className="flex items-center justify-between">
                <span className="text-ink-muted">FastAPI Server</span>
                <Badge variant={health ? 'forest' : 'brass'}>
                  {health ? 'Connected' : 'Standby'}
                </Badge>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-ink-muted">Current Phase</span>
                <span>{health?.phase ?? 'Offline'}</span>
              </div>
              <div className="border-t border-rule pt-2 text-[11px] text-ink-secondary">
                {health?.missing_credentials?.length
                  ? `Missing keys: ${health.missing_credentials.join(', ')}`
                  : health
                  ? 'All credentials reported configured.'
                  : 'Start uvicorn on port 8000 to inspect live backend readiness.'}
              </div>
            </CardContent>
          </Card>
        </section>

        {/* Recent Investigations & Search/Filter */}
        <ArchivalFolder
          caseId="DOSSIER LEDGER"
          classification="PRIVATE USER RECORDS (RLS)"
          title="Recent Investigations"
          subtitle="Records are isolated to your authenticated Supabase account."
          headerRight={
            <Link to="/archives">
              <Button variant="outline" size="sm">
                Full Case Archives
              </Button>
            </Link>
          }
        >
          <div className="space-y-4">
            <div className="flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-ink-muted" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Search case ID, title, or indicator..."
                  className="pl-9"
                  aria-label="Search recent investigations"
                />
              </div>
              <div className="w-full sm:w-52">
                <Select
                  value={verdictFilter}
                  onChange={(e) => setVerdictFilter(e.target.value as 'ALL' | VerdictType)}
                  aria-label="Filter by verdict"
                >
                  <option value="ALL">All Verdicts</option>
                  <option value="High Risk">High Risk</option>
                  <option value="Suspicious">Suspicious</option>
                  <option value="Likely Genuine">Likely Genuine</option>
                </Select>
              </div>
            </div>

            {loadingCases ? (
              <div className="flex items-center justify-center gap-2 py-10 font-mono text-xs text-ink-muted">
                <Loader2 className="h-4 w-4 animate-spin" />
                <span>Loading your private case records...</span>
              </div>
            ) : filteredCases.length === 0 ? (
              <div className="rounded-dossier border border-dashed border-rule-strong bg-parchment/60 p-8 text-center">
                <FileSearch className="mx-auto h-7 w-7 text-ink-muted" />
                <p className="mt-2 font-serif text-lg font-bold text-ink">
                  {analyses.length === 0
                    ? 'No Private Investigations Recorded Yet'
                    : 'No Matching Dossiers Found'}
                </p>
                <p className="mt-1 font-sans text-sm text-ink-secondary">
                  {analyses.length === 0
                    ? 'Your private case vault is empty. Live analysis persistence connects as detection modules are enabled in Phases 4–7.'
                    : 'Clear your search query or adjust the verdict filter.'}
                </p>
                <div className="mt-4 flex justify-center gap-2">
                  <Link to="/workspace">
                    <Button variant="primary" size="sm">
                      Open Detection Workspace
                    </Button>
                  </Link>
                  <Link to="/demo-dossier">
                    <Button variant="outline" size="sm">
                      View Demo Dossier Format
                    </Button>
                  </Link>
                </div>
              </div>
            ) : (
              <div className="divide-y divide-rule rounded-dossier border border-rule-strong bg-parchment-ivory">
                {filteredCases.map((item) => (
                  <div
                    key={item.id ?? item.case_id}
                    className="flex flex-col justify-between gap-3 p-4 sm:flex-row sm:items-center"
                  >
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-brass-dark">
                          {item.case_id}
                        </span>
                        <Badge variant="neutral">{item.module.replace('_', ' ')}</Badge>
                      </div>
                      <h3 className="font-serif text-base font-bold text-ink">{item.title}</h3>
                      <p className="font-sans text-xs text-ink-secondary">{item.subject_preview}</p>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 shrink-0">
                      <span className="font-mono text-xs font-semibold text-ink">
                        Risk: {item.risk_score}/100
                      </span>
                      <BureauStamp verdict={item.verdict} />
                      <Link to={`/results/${item.case_id}`}>
                        <Button variant="outline" size="sm">
                          Open Dossier
                        </Button>
                      </Link>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </ArchivalFolder>

        {/* Saved Reports Shelf */}
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between">
              <CardTitle>Pinned Saved Reports</CardTitle>
              <Link to="/saved" className="font-mono text-xs text-olive hover:underline">
                Manage Saved Reports -&gt;
              </Link>
            </div>
          </CardHeader>
          <CardContent>
            {savedCases.length === 0 ? (
              <p className="font-sans text-sm text-ink-secondary">
                No saved reports pinned yet. Bookmark any completed investigation dossier to see it
                here.
              </p>
            ) : (
              <div className="grid gap-3 md:grid-cols-2">
                {savedCases.map((saved) => (
                  <div
                    key={saved.id ?? saved.case_id}
                    className="flex items-start justify-between gap-3 rounded-dossier border border-rule bg-parchment/70 p-3.5"
                  >
                    <div>
                      <span className="font-mono text-[11px] text-brass-dark">{saved.case_id}</span>
                      <p className="font-serif text-sm font-bold text-ink">{saved.title}</p>
                      {saved.investigator_note && (
                        <p className="mt-1 font-mono text-[11px] text-ink-secondary">
                          Note: {saved.investigator_note}
                        </p>
                      )}
                    </div>
                    <Link to={`/results/${saved.case_id}`}>
                      <Button variant="ghost" size="sm">
                        View
                      </Button>
                    </Link>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    </BureauShell>
  );
}
