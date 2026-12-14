import { Loader2, Scale } from 'lucide-react';
import { Navigate, useLocation } from 'react-router-dom';
import { useAuth } from '@/contexts/AuthContext';

export function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { user, loading } = useAuth();
  const location = useLocation();

  if (loading) {
    return (
      <div className="flex min-h-screen flex-col items-center justify-center bg-parchment px-4">
        <div className="paper-surface flex flex-col items-center gap-3 rounded-dossier border border-rule-strong px-8 py-7 shadow-dossier">
          <Scale className="h-7 w-7 text-olive" />
          <div className="flex items-center gap-2 font-mono text-xs uppercase tracking-widest text-ink-secondary">
            <Loader2 className="h-4 w-4 animate-spin text-olive" />
            <span>Verifying Bureau Credentials...</span>
          </div>
        </div>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />;
  }

  return <>{children}</>;
}
