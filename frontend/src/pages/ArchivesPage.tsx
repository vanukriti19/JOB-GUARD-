import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Archive, Loader2, Search, Trash2 } from 'lucide-react';
import { BureauShell } from '@/components/layout/BureauShell';
import { BureauStamp } from '@/components/bureau/BureauStamp';
import { BureauAlert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { useAuth } from '@/contexts/AuthContext';
import { deleteUserAnalysis, fetchUserAnalyses } from '@/lib/bureauService';
import type { VerdictType } from '@/styles/bureau-tokens';
import type { InvestigationReport, InvestigationTypeId } from '@/types/bureau';

export function ArchivesPage() {
  const { user, session } = useAuth();
  const [cases, setCases] = useState<InvestigationReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [query, setQuery] = useState('');
  const [verdictFilter, setVerdictFilter] = useState<'ALL' | VerdictType>('ALL');
  const [moduleFilter, setModuleFilter] = useState<'ALL' | InvestigationTypeId>('ALL');

  const loadCases = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const rows = await fetchUserAnalyses(user.id);
      setCases(rows);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to load case archives.');
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    loadCases();
  }, [loadCases]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return cases.filter((item) => {
      const okV = verdictFilter === 'ALL' || item.verdict === verdictFilter;
      const okM = moduleFilter === 'ALL' || item.module === moduleFilter;
      const okQ =
        !q ||
        item.case_id.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.subject_preview.toLowerCase().includes(q);
      return okV && okM && okQ;
    });
  }, [cases, query, verdictFilter, moduleFilter]);

  async function handleDeleteCase(item: InvestigationReport) {
    if (!user || !item.id) return;
    setDeletingId(item.id);
    setErrorMsg(null);
    setNotice(null);
    try {
      await deleteUserAnalysis(user.id, item.id, session?.access_token);
      setCases((prev) => prev.filter((c) => c.id !== item.id));
      setNotice(`Permanently removed ${item.case_id} and any linked private storage files.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete case.');
    } finally {
      setDeletingId(null);
    }
  }

  return (
    <BureauShell
      title="My Case Archives"
      subtitle="Search, filter, inspect, and permanently delete your private fraud investigations."
      sectionCode="ARCHIVES // CASE VAULT"
    >
      <div className="space-y-5">
        {errorMsg && (
          <BureauAlert tone="danger" title="Archive Error">
            {errorMsg}
          </BureauAlert>
        )}
        {notice && (
          <BureauAlert tone="success" title="Archive Updated">
            {notice}
          </BureauAlert>
        )}

        {/* Filter Bar */}
        <div className="paper-surface grid gap-3 rounded-dossier border border-rule-strong p-4 sm:grid-cols-12">
          <div className="relative sm:col-span-6">
            <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-ink-muted" />
            <Input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter by Case ID, company, or summary..."
              className="pl-9"
            />
          </div>
          <div className="sm:col-span-3">
            <Select
              value={moduleFilter}
              onChange={(e) =>
                setModuleFilter(e.target.value as 'ALL' | InvestigationTypeId)
              }
              aria-label="Filter by module"
            >
              <option value="ALL">All Desks</option>
              <option value="job">Job Listing</option>
              <option value="internship">Internship</option>
              <option value="email">Email</option>
              <option value="message">Message</option>
              <option value="url">URL</option>
              <option value="document">PDF Document</option>
              <option value="image">Screenshot</option>
              <option value="offer_letter">Offer Letter</option>
            </Select>
          </div>
          <div className="sm:col-span-3">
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

        {/* Archive List */}
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-12 font-mono text-xs text-ink-muted">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span>Loading your encrypted archives...</span>
          </div>
        ) : filtered.length === 0 ? (
          <div className="paper-surface rounded-dossier border border-dashed border-rule-strong p-10 text-center">
            <Archive className="mx-auto h-8 w-8 text-ink-muted" />
            <h2 className="mt-2 font-serif text-xl font-bold text-ink">
              {cases.length === 0
                ? 'Your Private Case Archive Is Empty'
                : 'No Archived Dossiers Match'}
            </h2>
            <p className="mt-1 font-sans text-sm text-ink-secondary">
              {cases.length === 0
                ? 'Completed analyses linked to your Supabase user account will appear here.'
                : 'Adjust your search query or filters to view matching dossiers.'}
            </p>
            <div className="mt-4 flex justify-center gap-2">
              <Link to="/workspace">
                <Button variant="primary" size="sm">
                  Open Detection Workspace
                </Button>
              </Link>
              <Link to="/demo-dossier">
                <Button variant="outline" size="sm">
                  View Public Demo Dossier
                </Button>
              </Link>
            </div>
          </div>
        ) : (
          <div className="space-y-3">
            {filtered.map((item) => (
              <article
                key={item.id ?? item.case_id}
                className="paper-surface flex flex-col justify-between gap-4 rounded-dossier border border-rule-strong p-4 shadow-card sm:flex-row sm:items-center"
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-brass-dark">
                      {item.case_id}
                    </span>
                    <Badge variant="neutral">{item.module.replace('_', ' ')}</Badge>
                    <span className="font-mono text-[11px] text-ink-muted">
                      {new Date(item.created_at).toLocaleDateString()}
                    </span>
                  </div>
                  <h3 className="font-serif text-lg font-bold text-ink">{item.title}</h3>
                  <p className="font-sans text-xs text-ink-secondary">{item.subject_preview}</p>
                </div>

                <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                  <BureauStamp verdict={item.verdict} />
                  <Link to={`/results/${item.case_id}`}>
                    <Button variant="outline" size="sm">
                      Inspect
                    </Button>
                  </Link>
                  <Button
                    type="button"
                    variant="ghost"
                    size="sm"
                    disabled={deletingId === item.id}
                    onClick={() => handleDeleteCase(item)}
                    aria-label={`Delete ${item.case_id}`}
                    className="text-burgundy hover:bg-burgundy-tint"
                  >
                    <Trash2 className="h-4 w-4" />
                  </Button>
                </div>
              </article>
            ))}
          </div>
        )}
      </div>
    </BureauShell>
  );
}
