import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from 'react';
import type { Session, User } from '@supabase/supabase-js';
import { isSupabaseConfigured, supabase } from '@/lib/supabase';
import type { UserProfile } from '@/types/bureau';

interface AuthActionResult {
  error: string | null;
  requiresEmailVerification?: boolean;
}

interface AuthContextValue {
  user: User | null;
  session: Session | null;
  profile: UserProfile | null;
  loading: boolean;
  isConfigured: boolean;
  isPasswordRecovery: boolean;
  clearPasswordRecovery: () => void;
  signIn: (email: string, password: string) => Promise<AuthActionResult>;
  signUp: (params: {
    email: string;
    password: string;
    displayName: string;
    retainOriginalContent: boolean;
  }) => Promise<AuthActionResult>;
  resendVerification: (email: string) => Promise<AuthActionResult>;
  signOut: () => Promise<void>;
  requestPasswordReset: (email: string) => Promise<AuthActionResult>;
  updatePassword: (newPassword: string) => Promise<AuthActionResult>;
  updateProfile: (patch: {
    display_name: string;
    retain_original_content: boolean;
    high_risk_alerts: boolean;
  }) => Promise<AuthActionResult>;
  refreshProfile: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [user, setUser] = useState<User | null>(null);
  const [profile, setProfile] = useState<UserProfile | null>(null);
  const [loading, setLoading] = useState<boolean>(isSupabaseConfigured);
  const [isPasswordRecovery, setIsPasswordRecovery] = useState(false);

  const loadProfile = useCallback(async (userId: string) => {
    if (!supabase) return;
    const { data, error } = await supabase
      .from('profiles')
      .select('id, display_name, retain_original_content, high_risk_alerts, created_at, updated_at')
      .eq('id', userId)
      .maybeSingle();

    if (!error && data) {
      setProfile(data as UserProfile);
    } else if (!error && !data) {
      // Fallback create if user existed before trigger was applied
      const { data: created } = await supabase
        .from('profiles')
        .upsert({ id: userId, display_name: '', retain_original_content: false })
        .select('id, display_name, retain_original_content, high_risk_alerts, created_at, updated_at')
        .single();
      if (created) setProfile(created as UserProfile);
    }
  }, []);

  useEffect(() => {
    if (!supabase) {
      setLoading(false);
      return;
    }

    let active = true;

    supabase.auth.getSession().then(({ data }) => {
      if (!active) return;
      setSession(data.session);
      setUser(data.session?.user ?? null);
      if (data.session?.user) {
        loadProfile(data.session.user.id).finally(() => {
          if (active) setLoading(false);
        });
      } else {
        setLoading(false);
      }
    });

    const { data: listener } = supabase.auth.onAuthStateChange((event, nextSession) => {
      if (!active) return;
      if (event === 'PASSWORD_RECOVERY') {
        setIsPasswordRecovery(true);
      }
      setSession(nextSession);
      setUser(nextSession?.user ?? null);
      if (nextSession?.user) {
        loadProfile(nextSession.user.id);
      } else {
        setProfile(null);
      }
      setLoading(false);
    });

    return () => {
      active = false;
      listener.subscription.unsubscribe();
    };
  }, [loadProfile]);

  const signIn = useCallback(async (email: string, password: string): Promise<AuthActionResult> => {
    if (!supabase) {
      return {
        error:
          'Supabase client credentials (VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY) are not configured in frontend/.env.',
      };
    }
    const { error } = await supabase.auth.signInWithPassword({ email, password });
    return { error: error ? error.message : null };
  }, []);

  const signUp = useCallback(
    async ({
      email,
      password,
      displayName,
      retainOriginalContent,
    }: {
      email: string;
      password: string;
      displayName: string;
      retainOriginalContent: boolean;
    }): Promise<AuthActionResult> => {
      if (!supabase) {
        return {
          error:
            'Supabase client credentials (VITE_SUPABASE_URL and VITE_SUPABASE_ANON_KEY) are not configured in frontend/.env.',
        };
      }
      const { data, error } = await supabase.auth.signUp({
        email,
        password,
        options: {
          emailRedirectTo: `${window.location.origin}/login`,
          data: {
            display_name: displayName.trim(),
            retain_original_content: retainOriginalContent,
          },
        },
      });
      if (error) return { error: error.message };
      return {
        error: null,
        requiresEmailVerification: !data.session,
      };
    },
    []
  );

  const resendVerification = useCallback(async (email: string): Promise<AuthActionResult> => {
    if (!supabase) {
      return { error: 'Supabase is not configured.' };
    }
    const { error } = await supabase.auth.resend({
      type: 'signup',
      email,
      options: { emailRedirectTo: `${window.location.origin}/login` },
    });
    return { error: error ? error.message : null };
  }, []);

  const signOut = useCallback(async () => {
    if (supabase) {
      await supabase.auth.signOut();
    }
    setSession(null);
    setUser(null);
    setProfile(null);
  }, []);

  const requestPasswordReset = useCallback(async (email: string): Promise<AuthActionResult> => {
    if (!supabase) {
      return {
        error:
          'Supabase client credentials are not configured in frontend/.env.',
      };
    }
    const { error } = await supabase.auth.resetPasswordForEmail(email, {
      redirectTo: `${window.location.origin}/login?mode=update-password`,
    });
    return { error: error ? error.message : null };
  }, []);

  const updatePassword = useCallback(async (newPassword: string): Promise<AuthActionResult> => {
    if (!supabase) {
      return { error: 'Supabase is not configured.' };
    }
    const { error } = await supabase.auth.updateUser({ password: newPassword });
    if (!error) setIsPasswordRecovery(false);
    return { error: error ? error.message : null };
  }, []);

  const updateProfile = useCallback(
    async (patch: {
      display_name: string;
      retain_original_content: boolean;
      high_risk_alerts: boolean;
    }): Promise<AuthActionResult> => {
      if (!supabase || !user) {
        return { error: 'Active authenticated session is required.' };
      }
      const { data, error } = await supabase
        .from('profiles')
        .upsert({
          id: user.id,
          display_name: patch.display_name.trim(),
          retain_original_content: patch.retain_original_content,
          high_risk_alerts: patch.high_risk_alerts,
        })
        .select('id, display_name, retain_original_content, high_risk_alerts, created_at, updated_at')
        .single();

      if (error) return { error: error.message };
      setProfile(data as UserProfile);
      return { error: null };
    },
    [user]
  );

  const refreshProfile = useCallback(async () => {
    if (user) await loadProfile(user.id);
  }, [user, loadProfile]);

  return (
    <AuthContext.Provider
      value={{
        user,
        session,
        profile,
        loading,
        isConfigured: isSupabaseConfigured,
        isPasswordRecovery,
        clearPasswordRecovery: () => setIsPasswordRecovery(false),
        signIn,
        signUp,
        resendVerification,
        signOut,
        requestPasswordReset,
        updatePassword,
        updateProfile,
        refreshProfile,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
