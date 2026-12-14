import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { ProtectedRoute } from '@/components/auth/ProtectedRoute';
import { AuthProvider } from '@/contexts/AuthContext';
import { AboutPage } from '@/pages/AboutPage';
import { AccountSettingsPage } from '@/pages/AccountSettingsPage';
import { ArchivesPage } from '@/pages/ArchivesPage';
import { CommunityReportsPage } from '@/pages/CommunityReportsPage';
import { DashboardPage } from '@/pages/DashboardPage';
import { DemoDossierPage } from '@/pages/DemoDossierPage';
import { DesignSystemPage } from '@/pages/DesignSystemPage';
import { LandingPage } from '@/pages/LandingPage';
import { LoginPage } from '@/pages/LoginPage';
import { PrivacySecurityPage } from '@/pages/PrivacySecurityPage';
import { RegisterPage } from '@/pages/RegisterPage';
import { ResultsPage } from '@/pages/ResultsPage';
import { SavedReportsPage } from '@/pages/SavedReportsPage';
import { WorkspacePage } from '@/pages/WorkspacePage';

export function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Routes>
          {/* Public & Guest-Accessible Investigation Routes */}
          <Route path="/" element={<LandingPage />} />
          <Route path="/login" element={<LoginPage />} />
          <Route path="/register" element={<RegisterPage />} />
          <Route path="/workspace" element={<WorkspacePage />} />
          <Route path="/results" element={<ResultsPage />} />
          <Route path="/results/:caseId" element={<ResultsPage />} />
          <Route path="/community" element={<CommunityReportsPage />} />
          <Route path="/privacy" element={<PrivacySecurityPage />} />
          <Route path="/about" element={<AboutPage />} />
          <Route path="/demo-dossier" element={<DemoDossierPage />} />
          <Route path="/design-system" element={<DesignSystemPage />} />

          {/* Protected Investigator Account Routes (Supabase Auth Required) */}
          <Route
            path="/dashboard"
            element={
              <ProtectedRoute>
                <DashboardPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/archives"
            element={
              <ProtectedRoute>
                <ArchivesPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/saved"
            element={
              <ProtectedRoute>
                <SavedReportsPage />
              </ProtectedRoute>
            }
          />
          <Route
            path="/settings"
            element={
              <ProtectedRoute>
                <AccountSettingsPage />
              </ProtectedRoute>
            }
          />

          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </BrowserRouter>
    </AuthProvider>
  );
}

export default App;
