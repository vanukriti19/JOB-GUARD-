import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Loader2, PlusCircle, Search, ShieldAlert, Users } from 'lucide-react';
import { BureauShell } from '@/components/layout/BureauShell';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauStamp } from '@/components/bureau/BureauStamp';
import { BureauAlert } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Select } from '@/components/ui/select';
import { Textarea } from '@/components/ui/textarea';
import { useAuth } from '@/contexts/AuthContext';
import { fetchPublicCommunityReports, submitCommunityReport } from '@/lib/bureauService';
import type { CommunityScamReport, InvestigationTypeId } from '@/types/bureau';

export function CommunityReportsPage() {
  const { user, isConfigured } = useAuth();
  const [reports, setReports] = useState<CommunityScamReport[]>([]);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);

  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<'ALL' | InvestigationTypeId>('ALL');

  const [showForm, setShowForm] = useState(false);
  const [brand, setBrand] = useState('');
  const [channel, setChannel] = useState('');
  const [indicator, setIndicator] = useState('');
  const [summary, setSummary] = useState('');
  const [newCategory, setNewCategory] = useState<InvestigationTypeId>('message');
  const [submitting, setSubmitting] = useState(false);
  const [formNotice, setFormNotice] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);

  const loadReports = useCallback(async () => {
    setLoading(true);
    setLoadError(null);
    try {
      const list = await fetchPublicCommunityReports();
      setReports(list);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to fetch community ledger.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return reports.filter((r) => {
      const okCat = category === 'ALL' || r.category === category;
      const okQ =
        !q ||
        r.impersonated_brand.toLowerCase().includes(q) ||
        r.suspicious_indicator.toLowerCase().includes(q) ||
        r.summary.toLowerCase().includes(q);
      return okCat && okQ;
    });
  }, [reports, search, category]);

  async function handleSubmitTip(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    setFormNotice(null);

    if (!user) {
      setFormError('Sign in to submit a community scam report.');
      return;
    }

    if (!brand.trim() || !indicator.trim() || summary.trim().length < 15) {
      setFormError('Provide the claimed brand/company, key scam indicator, and a summary (15+ chars).');
      return;
    }

    setSubmitting(true);
    try {
      await submitCommunityReport(user.id, {
        category: newCategory,
        impersonated_brand: brand,
        channel,
        suspicious_indicator: indicator,
        summary,
      });
      setBrand('');
      setChannel('');
      setIndicator('');
      setSummary('');
      setShowForm(false);
      setFormNotice(
        'Report submitted with status "pending" for moderation. Public visibility activates once approved; your reporter identity is never exposed publicly.'
      );
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to submit report.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <BureauShell
      title="Community Scam Reports"
      subtitle="Anonymized public intelligence ledger of approved recruitment scam patterns (reporter identities never exposed)."
      sectionCode="INTELLIGENCE // PUBLIC LEDGER"
      actions={
        user ? (
          <Button
            variant="brass"
            size="sm"
            onClick={() => setShowForm((prev) => !prev)}
          >
            <PlusCircle className="h-3.5 w-3.5" />
            {showForm ? 'Close Submission Form' : 'Report Scam Pattern'}
          </Button>
        ) : (
          <Link to="/login">
            <Button variant="brass" size="sm">
              Sign In to Report Scam
            </Button>
          </Link>
        )
      }
    >
      <div className="space-y-6">
        {!isConfigured && (
          <BureauAlert tone="warning" title="Supabase Not Configured">
            Connect Supabase environment variables and run migrations to enable live community
            ledger queries and moderated tip submissions.
          </BureauAlert>
        )}

        {loadError && (
          <BureauAlert tone="danger" title="Ledger Query Error">
            {loadError}
          </BureauAlert>
        )}

        {formNotice && (
          <BureauAlert tone="success" title="Submission Queued for Moderation">
            {formNotice}
          </BureauAlert>
        )}

        {showForm && user && (
          <ArchivalFolder
            caseId="TIP // INTAKE"
            classification="ANONYMIZED COMMUNITY REPORT"
            title="Submit Recruitment Scam Intelligence"
            subtitle="Never include your own SSN, bank details, or private victim identifiers."
          >
            <form onSubmit={handleSubmitTip} className="space-y-4">
              {formError && (
                <BureauAlert tone="danger" title="Incomplete Tip">
                  {formError}
                </BureauAlert>
              )}

              <div className="grid gap-4 sm:grid-cols-3">
                <div>
                  <label className="typewriter-label block pb-1.5">Category</label>
                  <Select
                    value={newCategory}
                    onChange={(e) => setNewCategory(e.target.value as InvestigationTypeId)}
                  >
                    <option value="message">WhatsApp / Telegram / SMS</option>
                    <option value="offer_letter">Offer / Appointment Letter</option>
                    <option value="email">Recruitment Email</option>
                    <option value="job">Job Listing</option>
                    <option value="internship">Internship</option>
                    <option value="url">Suspicious URL</option>
                  </Select>
                </div>
                <div>
                  <label className="typewriter-label block pb-1.5">
                    Claimed / Impersonated Brand *
                  </label>
                  <Input
                    value={brand}
                    onChange={(e) => setBrand(e.target.value)}
                    placeholder="e.g., Global Logistics (Impersonated)"
                  />
                </div>
                <div>
                  <label className="typewriter-label block pb-1.5">Contact Channel</label>
                  <Input
                    value={channel}
                    onChange={(e) => setChannel(e.target.value)}
                    placeholder="e.g., Telegram + Gmail"
                  />
                </div>
              </div>

              <div>
                <label className="typewriter-label block pb-1.5">Primary Red Flag *</label>
                <Input
                  value={indicator}
                  onChange={(e) => setIndicator(e.target.value)}
                  placeholder="e.g., Upfront $150 onboarding kit deposit"
                />
              </div>

              <div>
                <label className="typewriter-label block pb-1.5">Pattern Summary *</label>
                <Textarea
                  rows={3}
                  value={summary}
                  onChange={(e) => setSummary(e.target.value)}
                  placeholder="Describe the script, domain pattern, or payment request without sharing personal PII..."
                />
              </div>

              <div className="flex justify-end gap-2">
                <Button type="button" variant="outline" onClick={() => setShowForm(false)}>
                  Cancel
                </Button>
                <Button type="submit" variant="primary" disabled={submitting}>
                  {submitting ? 'Submitting...' : 'Submit for Moderation'}
                </Button>
              </div>
            </form>
          </ArchivalFolder>
        )}

        {/* Search & Filter */}
        <div className="paper-surface flex flex-col gap-3 rounded-dossier border border-rule-strong p-4 sm:flex-row">
          <div className="relative flex-1">
            <Search className="pointer-events-none absolute left-3 top-3 h-4 w-4 text-ink-muted" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search impersonated brand, scam pattern, or channel..."
              className="pl-9"
            />
          </div>
          <div className="w-full sm:w-56">
            <Select
              value={category}
              onChange={(e) => setCategory(e.target.value as 'ALL' | InvestigationTypeId)}
            >
              <option value="ALL">All Categories</option>
              <option value="message">WhatsApp / Telegram / SMS</option>
              <option value="offer_letter">Offer Letters</option>
              <option value="internship">Internships</option>
              <option value="job">Job Listings</option>
              <option value="email">Emails</option>
              <option value="url">URLs</option>
            </Select>
          </div>
        </div>

        {/* Reports List */}
        {loading ? (
          <div className="flex items-center justify-center gap-2 py-12 font-mono text-xs text-ink-muted">
            <Loader2 className="h-4 w-4 animate-spin" />
            <span>Querying approved community ledger...</span>
          </div>
        ) : filtered.length === 0 ? (
          <div className="paper-surface rounded-dossier border border-dashed border-rule-strong p-10 text-center">
            <ShieldAlert className="mx-auto h-8 w-8 text-ink-muted" />
            <p className="mt-2 font-serif text-lg font-bold text-ink">
              {reports.length === 0
                ? 'No Approved Community Reports Yet'
                : 'No Community Reports Match'}
            </p>
            <p className="mt-1 font-sans text-sm text-ink-secondary">
              {reports.length === 0
                ? 'Approved scam pattern reports appear here automatically once moderated in Supabase.'
                : 'Try clearing your search or selecting another category.'}
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {filtered.map((item) => (
              <article
                key={item.id}
                className="paper-surface rounded-dossier border border-rule-strong p-5 shadow-card"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-xs font-semibold text-brass-dark">
                        {item.id}
                      </span>
                      <Badge variant="neutral">{item.category.replace('_', ' ')}</Badge>
                      <Badge variant="forest">Approved</Badge>
                      <span className="font-mono text-[11px] text-ink-muted">
                        Logged {item.reported_at}
                      </span>
                    </div>
                    <h3 className="font-serif text-lg font-bold text-ink">
                      {item.impersonated_brand}
                    </h3>
                  </div>

                  <BureauStamp verdict={item.verdict} />
                </div>

                <p className="mt-2 font-sans text-sm leading-relaxed text-ink-secondary">
                  {item.summary}
                </p>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-rule pt-3 font-mono text-xs text-ink-muted">
                  <span>
                    Channel: <strong className="text-ink">{item.channel}</strong> • Pattern:{' '}
                    <strong className="text-burgundy">{item.suspicious_indicator}</strong>
                  </span>
                  <span className="inline-flex items-center gap-1 text-olive">
                    <Users className="h-3.5 w-3.5" />
                    {item.corroborations} Corroborations
                  </span>
                </div>
              </article>
            ))}
          </div>
        )}
      </div>
    </BureauShell>
  );
}
