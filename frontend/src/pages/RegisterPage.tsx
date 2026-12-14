import { useEffect, useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { MailCheck, UserPlus } from 'lucide-react';
import { PublicLayout } from '@/components/layout/PublicLayout';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauAlert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useAuth } from '@/contexts/AuthContext';
import { formatEmailConfirmationNotice, getPendingSaveDraft } from '@/lib/guestReports';
import { resolveSafeInternalRedirect } from '@/lib/safeRedirect';

export function RegisterPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const { user, isConfigured, signUp, resendVerification } = useAuth();

  const fromPath = resolveSafeInternalRedirect(
    (location.state as { from?: string } | null)?.from,
    '/dashboard'
  );
  const pendingSaveWorkflow =
    fromPath.startsWith('/results/') || Boolean(getPendingSaveDraft());

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [retainUploads, setRetainUploads] = useState(false);
  const [acceptedCharter, setAcceptedCharter] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [resending, setResending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [verificationPendingEmail, setVerificationPendingEmail] = useState<string | null>(null);
  const [resendNotice, setResendNotice] = useState<string | null>(null);

  useEffect(() => {
    if (user) {
      navigate(fromPath, { replace: true });
    }
  }, [user, fromPath, navigate]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setResendNotice(null);

    if (fullName.trim().length < 2) {
      setError('Please enter your full name or investigator alias.');
      return;
    }
    if (!email.includes('@')) {
      setError('Please enter a valid email address.');
      return;
    }
    if (password.length < 10) {
      setError('Use a strong passphrase of at least 10 characters.');
      return;
    }
    if (password !== confirmPassword) {
      setError('Passphrase confirmation does not match.');
      return;
    }
    if (!acceptedCharter) {
      setError('Please acknowledge the Privacy & Data Retention Charter before registering.');
      return;
    }

    setSubmitting(true);
    const result = await signUp({
      email: email.trim(),
      password,
      displayName: fullName.trim(),
      retainOriginalContent: retainUploads,
    });
    setSubmitting(false);

    if (result.error) {
      setError(result.error);
      return;
    }

    if (result.requiresEmailVerification) {
      setVerificationPendingEmail(email.trim());
    } else {
      navigate(fromPath, { replace: true });
    }
  }

  async function handleResend() {
    if (!verificationPendingEmail) return;
    setResending(true);
    setError(null);
    const { error: resendErr } = await resendVerification(verificationPendingEmail);
    setResending(false);
    if (resendErr) {
      setError(resendErr);
    } else {
      setResendNotice(`Verification link re-sent to ${verificationPendingEmail}.`);
    }
  }

  return (
    <PublicLayout>
      <div className="mx-auto max-w-xl px-4 py-12 sm:px-6">
        <ArchivalFolder
          caseId="AUTH // ENROLLMENT"
          classification="NEW INVESTIGATOR"
          title="Register Bureau Account"
          subtitle="Create a private workspace with strict Row Level Security and optional content retention."
        >
          <div className="space-y-5">
            {!isConfigured && (
              <BureauAlert tone="warning" title="Supabase Configuration Required">
                Configure <code>VITE_SUPABASE_URL</code> and <code>VITE_SUPABASE_ANON_KEY</code>{' '}
                in <code>frontend/.env</code> before registering accounts.
              </BureauAlert>
            )}

            <BureauAlert tone="info" title="Data Protection Default">
              By default, JobGuard does not retain original uploaded documents after inspection
              unless you explicitly opt in below.
            </BureauAlert>

            {error && (
              <BureauAlert tone="danger" title="Registration Error">
                {error}
              </BureauAlert>
            )}

            {verificationPendingEmail ? (
              <div className="space-y-4 rounded-dossier border border-forest bg-forest-tint/70 p-5">
                <div className="flex items-center gap-2 font-serif text-lg font-bold text-forest">
                  <MailCheck className="h-5 w-5" />
                  <span>Verify Your Email Address</span>
                </div>
                <p className="font-sans text-sm text-ink-secondary">
                  We dispatched a verification email to{' '}
                  <strong className="text-ink">{verificationPendingEmail}</strong>.{' '}
                  {formatEmailConfirmationNotice(pendingSaveWorkflow)}
                </p>
                {resendNotice && (
                  <p className="font-mono text-xs text-forest">{resendNotice}</p>
                )}
                <div className="flex flex-wrap gap-2">
                  <Link to="/login" state={location.state}>
                    <Button variant="primary" size="sm">
                      Go to Sign In
                    </Button>
                  </Link>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    disabled={resending}
                    onClick={handleResend}
                  >
                    {resending ? 'Sending...' : 'Resend Verification Email'}
                  </Button>
                </div>
              </div>
            ) : (
              <form onSubmit={handleSubmit} className="space-y-4" noValidate>
                <div>
                  <label className="typewriter-label block pb-1.5" htmlFor="reg-name">
                    Full Name
                  </label>
                  <Input
                    id="reg-name"
                    placeholder="A. Sharma"
                    value={fullName}
                    onChange={(e) => setFullName(e.target.value)}
                  />
                </div>

                <div>
                  <label className="typewriter-label block pb-1.5" htmlFor="reg-email">
                    Email Address
                  </label>
                  <Input
                    id="reg-email"
                    type="email"
                    autoComplete="email"
                    placeholder="you@example.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>

                <div className="grid gap-4 sm:grid-cols-2">
                  <div>
                    <label className="typewriter-label block pb-1.5" htmlFor="reg-pass">
                      Passphrase
                    </label>
                    <Input
                      id="reg-pass"
                      type="password"
                      autoComplete="new-password"
                      placeholder="Min 10 characters"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="typewriter-label block pb-1.5" htmlFor="reg-confirm">
                      Confirm Passphrase
                    </label>
                    <Input
                      id="reg-confirm"
                      type="password"
                      autoComplete="new-password"
                      placeholder="Repeat passphrase"
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                    />
                  </div>
                </div>

                <div className="space-y-2.5 rounded-dossier border border-rule bg-parchment/75 p-3.5 text-xs text-ink-secondary">
                  <label className="flex items-start gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={retainUploads}
                      onChange={(e) => setRetainUploads(e.target.checked)}
                      className="mt-0.5 accent-olive"
                    />
                    <span>
                      Optional: Retain encrypted original uploaded files in my private Supabase
                      vault for later re-inspection (off by default).
                    </span>
                  </label>

                  <label className="flex items-start gap-2.5 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={acceptedCharter}
                      onChange={(e) => setAcceptedCharter(e.target.checked)}
                      className="mt-0.5 accent-olive"
                    />
                    <span>
                      I acknowledge the{' '}
                      <Link to="/privacy" className="font-semibold text-olive underline">
                        Privacy &amp; Security Charter
                      </Link>{' '}
                      and understand JobGuard produces evidence-based risk assessments rather than
                      legal guarantees.
                    </span>
                  </label>
                </div>

                <Button type="submit" variant="primary" disabled={submitting} className="w-full">
                  <UserPlus className="h-4 w-4" />
                  {submitting ? 'Enrolling Account...' : 'Enroll Investigator Account'}
                </Button>
              </form>
            )}

            <div className="bureau-rule flex flex-wrap items-center justify-between gap-2 pt-4 text-xs">
              <span className="text-ink-secondary">
                Already enrolled?{' '}
                <Link to="/login" state={location.state} className="font-semibold text-olive underline">
                  Sign in here
                </Link>
              </span>
              <Link to="/demo-dossier" className="font-mono text-[11px] text-olive hover:underline">
                View Public Demo Dossier -&gt;
              </Link>
            </div>
          </div>
        </ArchivalFolder>
      </div>
    </PublicLayout>
  );
}
