import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Download, ExternalLink, LogOut, Save, ShieldAlert, Trash2 } from 'lucide-react';
import { BureauShell } from '@/components/layout/BureauShell';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauAlert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { useAuth } from '@/contexts/AuthContext';
import {
  deleteAccountPermanently,
  deletePrivateFile,
  exportPersonalDataBundle,
  getPrivateFileSignedUrl,
  listUserUploadedFiles,
} from '@/lib/bureauService';
import type { UploadedFileRecord } from '@/types/bureau';

export function AccountSettingsPage() {
  const { user, session, profile, updateProfile, signOut } = useAuth();
  const navigate = useNavigate();

  const [displayName, setDisplayName] = useState('');
  const [retainOriginal, setRetainOriginal] = useState(false);
  const [highRiskAlerts, setHighRiskAlerts] = useState(true);

  const [uploadedFiles, setUploadedFiles] = useState<UploadedFileRecord[]>([]);
  const [savingProfile, setSavingProfile] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [deletingAccount, setDeletingAccount] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deletePhrase, setDeletePhrase] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (profile) {
      setDisplayName(profile.display_name || '');
      setRetainOriginal(Boolean(profile.retain_original_content));
      setHighRiskAlerts(profile.high_risk_alerts ?? true);
    }
  }, [profile]);

  const loadFiles = useCallback(async () => {
    if (!user) return;
    try {
      const files = await listUserUploadedFiles(user.id);
      setUploadedFiles(files);
    } catch {
      // Handled silently if schema has not been applied yet
    }
  }, [user]);

  useEffect(() => {
    loadFiles();
  }, [loadFiles]);

  async function handleSave(e: FormEvent) {
    e.preventDefault();
    setSavingProfile(true);
    setNotice(null);
    setErrorMsg(null);
    const { error } = await updateProfile({
      display_name: displayName,
      retain_original_content: retainOriginal,
      high_risk_alerts: highRiskAlerts,
    });
    setSavingProfile(false);
    if (error) {
      setErrorMsg(error);
    } else {
      setNotice('Profile and retention preferences saved to Supabase.');
    }
  }

  async function handleExportData() {
    if (!user) return;
    setExporting(true);
    setErrorMsg(null);
    try {
      const bundle = await exportPersonalDataBundle(
        user.id,
        user.email,
        session?.access_token
      );
      const blob = new Blob([JSON.stringify(bundle, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `jobguard-export-${user.id.slice(0, 8)}.json`;
      link.click();
      URL.revokeObjectURL(url);
      setNotice('Personal investigation data exported as JSON.');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to export personal data.');
    } finally {
      setExporting(false);
    }
  }

  async function handleViewSignedFile(path: string) {
    setErrorMsg(null);
    try {
      const url = await getPrivateFileSignedUrl(path);
      window.open(url, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to sign download URL.');
    }
  }

  async function handleDeleteFile(file: UploadedFileRecord) {
    if (!user) return;
    setErrorMsg(null);
    try {
      await deletePrivateFile(user.id, file.id, file.storage_path);
      setUploadedFiles((prev) => prev.filter((f) => f.id !== file.id));
      setNotice(`Deleted "${file.original_filename}" from private storage.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to delete file.');
    }
  }

  async function handleDeleteAccount() {
    if (!session?.access_token || deletePhrase !== 'DELETE') return;
    setDeletingAccount(true);
    setErrorMsg(null);
    try {
      await deleteAccountPermanently(session.access_token);
      await signOut();
      navigate('/', { replace: true });
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Account deletion failed.');
      setDeletingAccount(false);
    }
  }

  async function handleSignOut() {
    await signOut();
    navigate('/login');
  }

  return (
    <BureauShell
      title="Account Settings"
      subtitle="Manage your Supabase profile, retention defaults, private files, data export, and account deletion."
      sectionCode="SETTINGS // PREFERENCES"
      actions={
        <Button type="button" variant="outline" size="sm" onClick={handleSignOut}>
          <LogOut className="h-3.5 w-3.5" />
          Sign Out
        </Button>
      }
    >
      <div className="space-y-6">
        {errorMsg && (
          <BureauAlert tone="danger" title="Account Operation Error">
            {errorMsg}
          </BureauAlert>
        )}

        {notice && (
          <BureauAlert tone="success" title="Account Updated">
            {notice}
          </BureauAlert>
        )}

        <ArchivalFolder
          caseId="PROFILE // CONFIG"
          classification="INVESTIGATOR PREFERENCES"
          title="Profile & Retention Policy"
          subtitle="Stored per-user under Row Level Security in public.profiles."
        >
          <form onSubmit={handleSave} className="space-y-5">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="typewriter-label block pb-1.5" htmlFor="set-name">
                  Display Name
                </label>
                <Input
                  id="set-name"
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Investigator Name"
                />
              </div>
              <div>
                <label className="typewriter-label block pb-1.5" htmlFor="set-email">
                  Account Email (Supabase Auth)
                </label>
                <Input id="set-email" value={user?.email ?? ''} disabled />
              </div>
            </div>

            <div className="space-y-3 rounded-dossier border border-rule bg-parchment/75 p-4 text-sm">
              <label className="flex items-start gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={retainOriginal}
                  onChange={(e) => setRetainOriginal(e.target.checked)}
                  className="mt-1 accent-olive"
                />
                <span>
                  <strong className="font-semibold text-ink">
                    Retain original submitted files &amp; excerpts by default
                  </strong>
                  <span className="block text-xs text-ink-secondary">
                    When disabled (recommended), only structured findings and redacted metadata are
                    kept after inspection.
                  </span>
                </span>
              </label>

              <label className="flex items-start gap-2.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={highRiskAlerts}
                  onChange={(e) => setHighRiskAlerts(e.target.checked)}
                  className="mt-1 accent-olive"
                />
                <span>
                  <strong className="font-semibold text-ink">
                    Highlight High-Risk verdicts in dashboard summaries
                  </strong>
                  <span className="block text-xs text-ink-secondary">
                    Prioritizes critical advance-fee and credential-phishing alerts.
                  </span>
                </span>
              </label>
            </div>

            <div className="flex justify-end">
              <Button type="submit" variant="primary" disabled={savingProfile}>
                <Save className="h-4 w-4" />
                {savingProfile ? 'Saving...' : 'Save Preferences'}
              </Button>
            </div>
          </form>
        </ArchivalFolder>

        {/* Private Storage Files Management */}
        <Card>
          <CardHeader>
            <CardTitle>My Private Uploaded Files ({uploadedFiles.length})</CardTitle>
          </CardHeader>
          <CardContent>
            {uploadedFiles.length === 0 ? (
              <p className="font-sans text-sm text-ink-secondary">
                No files are currently stored in your private <code>investigation-uploads</code>{' '}
                bucket folder.
              </p>
            ) : (
              <div className="space-y-2.5">
                {uploadedFiles.map((file) => (
                  <div
                    key={file.id}
                    className="flex flex-wrap items-center justify-between gap-3 rounded-dossier border border-rule bg-parchment/70 px-3.5 py-2.5"
                  >
                    <div>
                      <p className="font-mono text-xs font-semibold text-ink">
                        {file.original_filename}
                      </p>
                      <p className="font-mono text-[11px] text-ink-muted">
                        {(file.size_bytes / 1024).toFixed(1)} KB • {file.mime_type}
                      </p>
                    </div>
                    <div className="flex items-center gap-2">
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        onClick={() => handleViewSignedFile(file.storage_path)}
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                        Signed URL
                      </Button>
                      <Button
                        type="button"
                        variant="ghost"
                        size="sm"
                        onClick={() => handleDeleteFile(file)}
                        className="text-burgundy hover:bg-burgundy-tint"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </CardContent>
        </Card>

        <div className="grid gap-6 md:grid-cols-2">
          <Card>
            <CardHeader>
              <CardTitle>Portable Data Export</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="font-sans text-sm text-ink-secondary">
                Download a complete JSON export of your profile, analyses, flags, uploaded file
                metadata, and feedback records.
              </p>
              <Button
                type="button"
                variant="outline"
                disabled={exporting}
                onClick={handleExportData}
              >
                <Download className="h-4 w-4" />
                {exporting ? 'Preparing Export...' : 'Download Data Archive (JSON)'}
              </Button>
            </CardContent>
          </Card>

          <Card className="border-burgundy/60">
            <CardHeader>
              <div className="flex items-center gap-2 text-burgundy">
                <ShieldAlert className="h-4 w-4" />
                <CardTitle className="text-burgundy">Danger Zone — Delete Account</CardTitle>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <p className="font-sans text-sm text-ink-secondary">
                Permanently deletes your private Supabase Storage files, database records, and
                authentication account via the privileged FastAPI backend.
              </p>

              {!confirmDelete ? (
                <Button
                  type="button"
                  variant="burgundy"
                  size="sm"
                  onClick={() => setConfirmDelete(true)}
                >
                  <Trash2 className="h-3.5 w-3.5" />
                  Initiate Account Deletion
                </Button>
              ) : (
                <div className="space-y-2.5 rounded-dossier border border-burgundy bg-burgundy-tint/60 p-3">
                  <p className="font-mono text-xs text-burgundy">
                    Type <strong>DELETE</strong> to permanently erase your account:
                  </p>
                  <Input
                    value={deletePhrase}
                    onChange={(e) => setDeletePhrase(e.target.value)}
                    placeholder="DELETE"
                  />
                  <div className="flex gap-2">
                    <Button
                      type="button"
                      variant="burgundy"
                      size="sm"
                      disabled={deletePhrase !== 'DELETE' || deletingAccount}
                      onClick={handleDeleteAccount}
                    >
                      {deletingAccount ? 'Deleting...' : 'Permanently Delete Account'}
                    </Button>
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      onClick={() => {
                        setConfirmDelete(false);
                        setDeletePhrase('');
                      }}
                    >
                      Cancel
                    </Button>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>
        </div>
      </div>
    </BureauShell>
  );
}
