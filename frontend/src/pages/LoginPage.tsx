import { useEffect, useState, type FormEvent } from 'react';
import { Link, useLocation, useNavigate, useSearchParams } from 'react-router-dom';
import { Eye, EyeOff, KeyRound, LogIn } from 'lucide-react';
import { PublicLayout } from '@/components/layout/PublicLayout';
import { ArchivalFolder } from '@/components/bureau/ArchivalFolder';
import { BureauAlert } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { useAuth } from '@/contexts/AuthContext';
import { resolveSafeInternalRedirect } from '@/lib/safeRedirect';

export function LoginPage() {
  const navigate = useNavigate();
  const location = useLocation();
  const [searchParams] = useSearchParams();
  const {
    user,
    isConfigured,
    isPasswordRecovery,
    signIn,
    requestPasswordReset,
    updatePassword,
  } = useAuth();

  const fromPath = resolveSafeInternalRedirect(
    (location.state as { from?: string } | null)?.from,
    '/dashboard'
  );
  const recoveryMode = isPasswordRecovery || searchParams.get('mode') === 'update-password';

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmNewPassword, setConfirmNewPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [resetMode, setResetMode] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (user && !recoveryMode) {
      navigate(fromPath, { replace: true });
    }
  }, [user, recoveryMode, fromPath, navigate]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (recoveryMode) {
      if (newPassword.length < 10) {
        setError('New passphrase must be at least 10 characters.');
        return;
      }
      if (newPassword !== confirmNewPassword) {
        setError('Passphrase confirmation does not match.');
        return;
      }
      setSubmitting(true);
      const { error: updErr } = await updatePassword(newPassword);
      setSubmitting(false);
      if (updErr) {
        setError(updErr);
      } else {
        setNotice('Passphrase updated successfully. Redirecting to Control Room...');
        window.setTimeout(() => navigate('/dashboard', { replace: true }), 800);
      }
      return;
    }

    if (!email.trim() || !email.includes('@')) {
      setError('Enter a valid investigator email address.');
      return;
    }

    if (!resetMode && password.length < 8) {
      setError('Passphrase must be at least 8 characters.');
      return;
    }

    setSubmitting(true);
    if (resetMode) {
      const { error: resetErr } = await requestPasswordReset(email.trim());
      setSubmitting(false);
      if (resetErr) {
        setError(resetErr);
      } else {
        setNotice(
          `If an account exists for ${email.trim()}, a password recovery link has been dispatched.`
        );
      }
      return;
    }

    const { error: signInErr } = await signIn(email.trim(), password);
    setSubmitting(false);
    if (signInErr) {
      setError(signInErr);
    } else {
      navigate(fromPath, { replace: true });
    }
  }

  return (
    <PublicLayout>
      <div className="mx-auto max-w-xl px-4 py-12 sm:px-6">
        <ArchivalFolder
          caseId="AUTH // CLEARANCE"
          classification="INVESTIGATOR SIGN-IN"
          title={
            recoveryMode
              ? 'Set New Bureau Passphrase'
              : resetMode
              ? 'Recover Bureau Passphrase'
              : 'Investigator Sign-In'
          }
          subtitle="Access your private case archives, saved dossiers, and encrypted evidence files."
        >
          <div className="space-y-5">
            {!isConfigured && (
              <BureauAlert tone="warning" title="Supabase Configuration Required">
                Add <code>VITE_SUPABASE_URL</code> and <code>VITE_SUPABASE_ANON_KEY</code> to{' '}
                <code>frontend/.env</code> to enable live sign-in, email verification, and password
                reset.
              </BureauAlert>
            )}

            {error && (
              <BureauAlert tone="danger" title="Authentication Error">
                {error}
              </BureauAlert>
            )}
            {notice && (
              <BureauAlert tone="success" title="Bureau Dispatch">
                {notice}
              </BureauAlert>
            )}

            <form onSubmit={handleSubmit} className="space-y-4" noValidate>
              {recoveryMode ? (
                <>
                  <div>
                    <label className="typewriter-label block pb-1.5" htmlFor="new-pass">
                      New Passphrase
                    </label>
                    <Input
                      id="new-pass"
                      type="password"
                      autoComplete="new-password"
                      placeholder="Minimum 10 characters"
                      value={newPassword}
                      onChange={(e) => setNewPassword(e.target.value)}
                    />
                  </div>
                  <div>
                    <label className="typewriter-label block pb-1.5" htmlFor="confirm-new-pass">
                      Confirm New Passphrase
                    </label>
                    <Input
                      id="confirm-new-pass"
                      type="password"
                      autoComplete="new-password"
                      placeholder="Repeat passphrase"
                      value={confirmNewPassword}
                      onChange={(e) => setConfirmNewPassword(e.target.value)}
                    />
                  </div>
                </>
              ) : (
                <>
                  <div>
                    <label className="typewriter-label block pb-1.5" htmlFor="login-email">
                      Investigator Email
                    </label>
                    <Input
                      id="login-email"
                      type="email"
                      autoComplete="email"
                      placeholder="investigator@example.com"
                      value={email}
                      onChange={(e) => setEmail(e.target.value)}
                    />
                  </div>

                  {!resetMode && (
                    <div>
                      <div className="flex items-center justify-between pb-1.5">
                        <label className="typewriter-label" htmlFor="login-password">
                          Passphrase
                        </label>
                        <button
                          type="button"
                          onClick={() => {
                            setResetMode(true);
                            setError(null);
                            setNotice(null);
                          }}
                          className="font-mono text-[11px] text-olive hover:underline"
                        >
                          Forgot passphrase?
                        </button>
                      </div>
                      <div className="relative">
                        <Input
                          id="login-password"
                          type={showPassword ? 'text' : 'password'}
                          autoComplete="current-password"
                          placeholder="Minimum 8 characters"
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          className="pr-10"
                        />
                        <button
                          type="button"
                          onClick={() => setShowPassword((prev) => !prev)}
                          className="absolute right-2.5 top-2.5 text-ink-muted hover:text-ink"
                          aria-label={showPassword ? 'Hide password' : 'Show password'}
                        >
                          {showPassword ? (
                            <EyeOff className="h-4 w-4" />
                          ) : (
                            <Eye className="h-4 w-4" />
                          )}
                        </button>
                      </div>
                    </div>
                  )}
                </>
              )}

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Button type="submit" variant="primary" disabled={submitting} className="flex-1">
                  {resetMode || recoveryMode ? (
                    <KeyRound className="h-4 w-4" />
                  ) : (
                    <LogIn className="h-4 w-4" />
                  )}
                  {submitting
                    ? 'Processing...'
                    : recoveryMode
                    ? 'Update Passphrase'
                    : resetMode
                    ? 'Send Password Reset Email'
                    : 'Sign In to Bureau'}
                </Button>

                {resetMode && !recoveryMode && (
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => {
                      setResetMode(false);
                      setError(null);
                      setNotice(null);
                    }}
                  >
                    Back to Sign In
                  </Button>
                )}
              </div>
            </form>

            <div className="bureau-rule flex flex-wrap items-center justify-between gap-3 pt-4 text-xs">
              <span className="font-sans text-ink-secondary">
                New to JobGuard?{' '}
                <Link
                  to="/register"
                  state={location.state}
                  className="font-semibold text-olive underline"
                >
                  Register an investigator dossier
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
