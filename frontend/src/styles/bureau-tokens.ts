export const BUREAU_PALETTE = {
  parchment: '#F2E8D5',
  parchmentDeep: '#E9DDC5',
  olive: '#343B2B',
  forest: '#354A38',
  ink: '#25241F',
  burgundy: '#783D3D',
  brass: '#AD925C',
} as const;

export type VerdictType = 'Likely Genuine' | 'Suspicious' | 'High Risk';

export const VERDICT_META: Record<
  VerdictType,
  {
    code: string;
    description: string;
    stampClass: string;
  }
> = {
  'Likely Genuine': {
    code: 'CLR-01',
    description: 'Consistent recruiter metadata, verifiable signals, and no critical fraud patterns detected.',
    stampClass: 'border-forest text-forest bg-forest-tint/80',
  },
  Suspicious: {
    code: 'REV-02',
    description: 'Anomalies or unverified claims present. Manual verification is strongly recommended.',
    stampClass: 'border-amberwarn text-amberwarn bg-amberwarn-tint/85',
  },
  'High Risk': {
    code: 'FRD-03',
    description: 'Multiple strong fraud indicators (advance fees, impersonation, phishing, or coercive urgency).',
    stampClass: 'border-burgundy text-burgundy bg-burgundy-tint/85',
  },
};

export interface DetectionModuleSpec {
  id: string;
  code: string;
  title: string;
  inputMode: string;
  description: string;
}

export const DETECTION_MODULES: DetectionModuleSpec[] = [
  {
    id: 'job',
    code: 'MOD-01',
    title: 'Job Listings',
    inputMode: 'Text / Posting Copy',
    description: 'Evaluates compensation realism, ghost-job markers, fee demands, and role legitimacy.',
  },
  {
    id: 'internship',
    code: 'MOD-02',
    title: 'Internships',
    inputMode: 'Text / Offer Details',
    description: 'Detects paid-internship traps, training-fee schemes, and fabricated university tie-ups.',
  },
  {
    id: 'email',
    code: 'MOD-03',
    title: 'Recruitment Emails',
    inputMode: 'EML / Raw Headers / Text',
    description: 'Inspects reply-to mismatches, free-webmail impersonation, and header spoofing signals.',
  },
  {
    id: 'message',
    code: 'MOD-04',
    title: 'WhatsApp / Telegram / SMS',
    inputMode: 'Chat Transcript',
    description: 'Flags task-scam workflows, off-platform lures, and high-pressure recruitment scripts.',
  },
  {
    id: 'url',
    code: 'MOD-05',
    title: 'Suspicious URLs',
    inputMode: 'URL / Domain',
    description: 'Cross-checks domain age via WHOIS/RDAP, Safe Browsing, VirusTotal, and lookalike typosquatting.',
  },
  {
    id: 'document',
    code: 'MOD-06',
    title: 'PDF & Offer Letters',
    inputMode: 'PDF / DOCX Upload',
    description: 'Extracts text and metadata via PyMuPDF & python-docx to expose forged appointment letters.',
  },
  {
    id: 'image',
    code: 'MOD-07',
    title: 'Screenshots & Certificates',
    inputMode: 'PNG / JPG / WEBP OCR',
    description: 'Runs Tesseract OCR on chat screenshots, certificates, and visual recruitment notices.',
  },
];
