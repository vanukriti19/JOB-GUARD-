import { Link } from 'react-router-dom';
import { Database, FileCheck2, Lock, ShieldCheck, ShieldOff } from 'lucide-react';
import { PublicLayout } from '@/components/layout/PublicLayout';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';

const CONTROLS = [
  {
    icon: Database,
    title: 'Forced Row Level Security (RLS)',
    detail:
      'All six PostgreSQL tables (profiles, analyses, analysis_flags, uploaded_files, community_reports, user_feedback) enforce forced RLS. Private investigations can only be read, created, or deleted by their owning auth.uid().',
  },
  {
    icon: Lock,
    title: 'Private Storage & Signed URLs',
    detail:
      'Investigation attachments are stored in the private investigation-uploads bucket (public = false) under user-scoped folders with MIME/magic-byte validation and 60-second signed URL access.',
  },
  {
    icon: ShieldOff,
    title: 'Community Privacy & Moderation Separation',
    detail:
      'Public community listings read from public_community_reports, which excludes reporter_id completely. Ordinary users cannot modify moderation_status or view other users’ pending tips.',
  },
  {
    icon: ShieldCheck,
    title: 'Self-Service Export & Account Purge',
    detail:
      'Investigators control default file retention (off by default), can export all personal records as JSON, delete individual analyses/files, or erase their entire account and bucket objects via FastAPI.',
  },
];

export function PrivacySecurityPage() {
  return (
    <PublicLayout>
      <div className="mx-auto max-w-5xl space-y-8 px-4 py-10 sm:px-6">
        <ArchivalFolder
          caseId="CHARTER // SEC-01"
          classification="PRIVACY & SECURITY"
          title="JobGuard Privacy, Retention & Security Charter"
          subtitle="How the Bureau isolates applicant submissions, credentials, and private storage."
          headerRight={<Badge variant="forest">Service Role Server-Only</Badge>}
        >
          <div className="space-y-6">
            <div className="grid gap-4 md:grid-cols-2">
              {CONTROLS.map((ctrl) => {
                const Icon = ctrl.icon;
                return (
                  <Card key={ctrl.title}>
                    <CardHeader>
                      <div className="flex items-center gap-2">
                        <Icon className="h-4 w-4 text-forest" />
                        <CardTitle>{ctrl.title}</CardTitle>
                      </div>
                    </CardHeader>
                    <CardContent>
                      <p className="font-sans text-sm leading-relaxed text-ink-secondary">
                        {ctrl.detail}
                      </p>
                    </CardContent>
                  </Card>
                );
              })}
            </div>

            <div className="rounded-dossier border border-rule-strong bg-parchment/80 p-5 space-y-2">
              <div className="flex items-center gap-2 font-mono text-xs font-semibold uppercase tracking-wider text-ink">
                <FileCheck2 className="h-4 w-4 text-olive" />
                <span>Guest Mode, Provider Processing &amp; Untrusted Input Isolation</span>
              </div>
              <p className="font-sans text-sm leading-relaxed text-ink-secondary">
                Visitors can run investigations without registering. Guest submissions are processed
                ephemerally (<code>persisted = false</code>, <code>retain_original = false</code>,
                and active VirusTotal URL submission disabled) without creating database rows or
                private storage files, though analysis involves transmitting relevant text or URLs to
                JobGuard&apos;s backend and configured third-party AI or threat-intelligence
                providers to generate your dossier. JobGuard never embeds{' '}
                <code>SUPABASE_SERVICE_ROLE_KEY</code> or provider API keys in client code, never
                claims verification without supporting evidence, and treats every submission strictly
                as untrusted data.
              </p>
            </div>

            <div className="flex flex-wrap gap-3">
              <Link to="/workspace">
                <Button variant="primary">Open Detection Workspace</Button>
              </Link>
              <Link to="/settings">
                <Button variant="outline">Manage Retention &amp; Data Export</Button>
              </Link>
            </div>
          </div>
        </ArchivalFolder>
      </div>
    </PublicLayout>
  );
}
