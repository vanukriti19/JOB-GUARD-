import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bookmark, BookmarkMinus, Download, Loader2, Save } from 'lucide-react';
import { BureauShell } from '@/components/layout/BureauShell';
import { BureauStamp } from '@/components/bureau/BureauStamp';
import { BureauAlert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { useAuth } from '@/contexts/AuthContext';
import {
  fetchUserAnalyses,
  toggleSavedAnalysis,
  updateAnalysisNote,
} from '@/lib/bureauService';
import type { InvestigationReport } from '@/types/bureau';

export function SavedReportsPage() {
  const { user } = useAuth();
  const [savedList, setSavedList] = useState<InvestigationReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [savingId, setSavingId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadSaved = useCallback(async () => {
    if (!user) return;
    setLoading(true);
    setErrorMsg(null);
    try {
      const all = await fetchUserAnalyses(user.id);
      setSavedList(all.filter((a) => a.saved));
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to fetch saved reports.');
    } finally {
      setLoading(false);
    }
  }, [user]);

  useEffect(() => {
    loadSaved();
  }, [loadSaved]);

  function handleNoteChange(caseId: string, note: string) {
    setSavedList((prev) =>
      prev.map((item) =>
        item.case_id === caseId ? { ...item, investigator_note: note } : item
      )
    );
  }

  async function handleSaveNote(item: InvestigationReport) {
    if (!user || !item.id) return;
    setSavingId(item.id);
    setErrorMsg(null);
    setNotice(null);
    try {
      await updateAnalysisNote(user.id, item.id, item.investigator_note ?? '');
      setNotice(`Saved note on dossier ${item.case_id}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to save note.');
    } finally {
      setSavingId(null);
    }
  }

  async function handleUnsave(item: InvestigationReport) {
    if (!user || !item.id) return;
    setErrorMsg(null);
    setNotice(null);
    try {
      await toggleSavedAnalysis(user.id, item.id, false);
      setSavedList((prev) => prev.filter((c) => c.id !== item.id));
      setNotice(`Removed ${item.case_id} from Saved Reports.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to unsave report.');
    }
  }

  function exportReportJson(report: InvestigationReport) {
    const blob = new Blob([JSON.stringify(report, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${report.case_id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <BureauShell
      title="Saved Reports"
      subtitle="Bookmarked private dossiers with persisted investigator notes and JSON export."
      sectionCode="RECORDS // BOOKMARKS"
    >
      <div className="space-y-5">
        {errorMsg && (
          <BureauAlert tone="danger" title="Database Error">
            {errorMsg}
          </BureauAlert>
        )}
        {notice && (
          <BureauAlert tone="success" title="Saved Reports Updated">
            {notice}
          </BureauAlert>
        )}

        {loading ? (
          <div className="flex items-center justify-center gap-2 py-12 font-mono text-xs text-ink-muted">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span>Loading your bookmarked dossiers...</span>
          </div>
        ) : savedList.length === 0 ? (
          <div className="paper-surface rounded-dossier border border-dashed border-rule-strong p-10 text-center">
            <Bookmark className="mx-auto h-8 w-8 text-ink-muted" />
            <h2 className="mt-2 font-serif text-xl font-bold text-ink">
              No Saved Reports Yet
            </h2>
            <p className="mt-1 font-sans text-sm text-ink-secondary">
              Bookmark any completed dossier from Investigation Results or Case Archives to pin it
              here.
            </p>
            <div className="mt-4 flex justify-center gap-2">
              <Link to="/archives">
                <Button variant="outline" size="sm">
                  Browse Case Archives
                </Button>
              </Link>
              <Link to="/workspace">
                <Button variant="primary" size="sm">
                  Open Workspace
                </Button>
              </Link>
            </div>
          </div>
        ) : (
          <div className="grid gap-4">
            {savedList.map((item) => (
              <Card key={item.id ?? item.case_id}>
                <CardContent className="space-y-4">
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="font-mono text-xs font-semibold text-brass-dark">
                          {item.case_id}
                        </span>
                        <Badge variant="forest">Saved</Badge>
                      </div>
                      <h3 className="mt-1 font-serif text-lg font-bold text-ink">
                        {item.title}
                      </h3>
                      <p className="font-sans text-xs text-ink-secondary">
                        {item.subject_preview}
                      </p>
                    </div>
                    <BureauStamp verdict={item.verdict} />
                  </div>

                  <div className="grid gap-3 sm:grid-cols-12 sm:items-center">
                    <div className="sm:col-span-6">
                      <label className="typewriter-label block pb-1">Investigator Note</label>
                      <Input
                        value={item.investigator_note ?? ''}
                        onChange={(e) => handleNoteChange(item.case_id, e.target.value)}
                        placeholder="Add personal verification note..."
                      />
                    </div>
                    <div className="flex flex-wrap gap-2 sm:col-span-6 sm:justify-end sm:pt-5">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        disabled={savingId === item.id}
                        onClick={() => handleSaveNote(item)}
                      >
                        <Save className="h-3.5 w-3.5" />
                        Save Note
                      </Button>
                      <Link to={`/results/${item.case_id}`}>
                        <Button variant="primary" size="sm">
                          Open
                        </Button>
                      </Link>
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => exportReportJson(item)}
                      >
                        <Download className="h-3.5 w-3.5" />
                        JSON
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => handleUnsave(item)}
                        className="text-burgundy hover:bg-burgundy-tint"
                      >
                        <BookmarkMinus className="h-3.5 w-3.5" />
                        Remove
                      </Button>
                    </div>
                  </div>
                </CardContent>
              </Card>
            ))}
          </div>
        )}
      </div>
    </BureauShell>
  );
}
