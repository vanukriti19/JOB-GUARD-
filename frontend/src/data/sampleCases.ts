import type { CommunityScamReport, InvestigationReport } from '@/types/bureau';

export const SAMPLE_CASES: InvestigationReport[] = [
  {
    case_id: 'JG-SAMPLE-0142',
    module: 'offer_letter',
    title: 'Senior Data Analyst Offer — "Apex Global Logistics"',
    subject_preview: 'Offer letter requesting $185 refundable security deposit for company laptop dispatch.',
    risk_score: 88,
    verdict: 'High Risk',
    red_flags: [
      {
        code: 'PAY-01',
        title: 'Advance Equipment / Security Deposit Demand',
        severity: 'critical',
        explanation:
          'Legitimate employers do not require candidates to pay refundable deposits or onboarding fees via wire, gift card, or personal wallet before starting.',
      },
      {
        code: 'DOM-02',
        title: 'Unofficial Free-Webmail Recruiter Domain',
        severity: 'high',
        explanation:
          'Correspondence originates from apexlogistics.hrdesk@gmail.com rather than a verified corporate domain.',
      },
      {
        code: 'URG-01',
        title: 'Artificial 12-Hour Signing Pressure',
        severity: 'medium',
        explanation:
          'The letter threatens immediate revocation of the offer unless payment confirmation is sent within 12 hours.',
      },
    ],
    trust_indicators: [
      'Job description formatting mirrors standard corporate offer templates.',
    ],
    evidence: [
      {
        exhibit_code: 'EXH-01',
        source: 'Sample Rule Pattern // Payment Guard',
        summary: 'Explicit upfront payment clause detected in offer terms.',
        excerpt: '"Candidate must remit $185 refundable workstation deposit prior to orientation."',
      },
      {
        exhibit_code: 'EXH-02',
        source: 'Sample Header Inspection',
        summary: 'Reply-To address uses consumer webmail rather than corporate MX domain.',
        excerpt: 'Reply-To: apexlogistics.hrdesk@gmail.com',
      },
      {
        exhibit_code: 'EXH-03',
        source: 'External Verification (Pending Phase 6)',
        summary: 'Live WHOIS/RDAP and Safe Browsing checks are not yet active in Phase 2.',
        excerpt: 'Status: UNAVAILABLE — awaiting backend verification modules.',
      },
    ],
    ai_explanation:
      'SAMPLE PREVIEW: This sample dossier illustrates how JobGuard combines payment-demand pattern matching with recruiter domain mismatch evidence. Live AI contextual analysis will be enabled in Phase 5.',
    recommended_precautions: [
      'Do not transfer funds, crypto, or refundable deposits under any circumstance.',
      'Verify any claimed role directly on the real company’s official careers portal.',
      'Do not share passport, national ID, or banking credentials until verified independently.',
    ],
    external_verification: {
      google_safe_browsing: 'unavailable',
      virustotal: 'unavailable',
      whois_rdap: 'unavailable',
      notes: [
        'Sample dossier: external API verification will run live once Phase 6 integrations and API keys are configured.',
      ],
    },
    created_at: '2026-12-12T10:30:00Z',
    is_sample: true,
    saved: true,
    investigator_note: 'Classic advance-fee workstation scam pattern.',
  },
  {
    case_id: 'JG-SAMPLE-0138',
    module: 'internship',
    title: 'Summer Software Engineering Intern — Northbridge Systems',
    subject_preview: 'University portal referral with standard interview schedule and zero fee requests.',
    risk_score: 16,
    verdict: 'Likely Genuine',
    red_flags: [],
    trust_indicators: [
      'No upfront training, certificate, or registration fee requested.',
      'Structured multi-stage technical interview timeline stated clearly.',
      'Compensation range aligns with standard regional internship benchmarks.',
    ],
    evidence: [
      {
        exhibit_code: 'EXH-01',
        source: 'Sample Rule Pattern // Fee & Coercion Scan',
        summary: 'Zero payment, gift-card, or urgency-coercion triggers found.',
      },
      {
        exhibit_code: 'EXH-02',
        source: 'External Verification (Pending Phase 6)',
        summary: 'Domain reputation requires live RDAP/Safe Browsing check before final attestation.',
      },
    ],
    ai_explanation:
      'SAMPLE PREVIEW: No fraud markers appear in the sample text, though final domain verification remains marked unverified until Phase 6 live API checks are connected.',
    recommended_precautions: [
      'Confirm the recruiter’s email domain matches Northbridge Systems’ official website.',
      'Keep all interview communication inside official corporate email or campus placement channels.',
    ],
    external_verification: {
      google_safe_browsing: 'unavailable',
      virustotal: 'unavailable',
      whois_rdap: 'unavailable',
      notes: ['External verification pending Phase 6 backend integration.'],
    },
    created_at: '2026-12-11T15:45:00Z',
    is_sample: true,
    saved: false,
  },
  {
    case_id: 'JG-SAMPLE-0129',
    module: 'message',
    title: 'WhatsApp Part-Time App Review Task Solicitation',
    subject_preview: 'Unsolicited WhatsApp message promising $150–$400/day for rating hotel listings.',
    risk_score: 94,
    verdict: 'High Risk',
    red_flags: [
      {
        code: 'TSK-01',
        title: 'Task-Scam Earnings Claim',
        severity: 'critical',
        explanation:
          'Promises disproportionate daily payouts for trivial clicks/reviews—hallmark of prepaid task scams.',
      },
      {
        code: 'MSG-03',
        title: 'Unsolicited Messaging App Recruitment',
        severity: 'high',
        explanation:
          'Initiates hiring exclusively via WhatsApp/Telegram without a formal application or interview.',
      },
    ],
    trust_indicators: [],
    evidence: [
      {
        exhibit_code: 'EXH-01',
        source: 'Sample Rule Pattern // Task Scam Detector',
        summary: 'Unrealistic daily compensation promise for simple online rating tasks.',
        excerpt: '"Earn $250 daily working 30 minutes from phone, move to Telegram mentor now."',
      },
    ],
    ai_explanation:
      'SAMPLE PREVIEW: Unsolicited task-based income messages that redirect victims to Telegram "mentors" typically escalate into prepaid recharge traps.',
    recommended_precautions: [
      'Block and report the sender inside WhatsApp/Telegram.',
      'Never deposit money to "unlock" higher-commission task tiers.',
    ],
    external_verification: {
      google_safe_browsing: 'not_applicable',
      virustotal: 'not_applicable',
      whois_rdap: 'not_applicable',
      notes: ['No URL submitted in this message sample.'],
    },
    created_at: '2026-12-10T09:12:00Z',
    is_sample: true,
    saved: true,
    investigator_note: 'Telegram redirect task scam.',
  },
  {
    case_id: 'JG-SAMPLE-0121',
    module: 'url',
    title: 'Lookalike Careers Portal — careers-meridianhr[.]xyz',
    subject_preview: 'Recently shared short application link asking for SSN and bank routing upfront.',
    risk_score: 64,
    verdict: 'Suspicious',
    red_flags: [
      {
        code: 'PII-01',
        title: 'Premature Sensitive Identity Collection',
        severity: 'high',
        explanation:
          'Requests tax ID and bank routing numbers during initial application before any interview.',
      },
      {
        code: 'URL-04',
        title: 'Non-Standard TLD & Lookalike Naming',
        severity: 'medium',
        explanation:
          'Uses a hyphenated .xyz domain rather than the primary corporate domain.',
      },
    ],
    trust_indicators: ['Uses HTTPS transport encryption (does not guarantee legitimacy).'],
    evidence: [
      {
        exhibit_code: 'EXH-01',
        source: 'Sample URL & Form Pattern',
        summary: 'Sensitive PII fields detected prior to candidate screening.',
      },
    ],
    ai_explanation:
      'SAMPLE PREVIEW: Legitimate employers collect tax and payroll banking details only after formal onboarding, never on an unverified external form.',
    recommended_precautions: [
      'Do not submit national ID, SSN, or banking details on this domain.',
      'Cross-check domain registration age once Phase 6 WHOIS/RDAP integration is enabled.',
    ],
    external_verification: {
      google_safe_browsing: 'unavailable',
      virustotal: 'unavailable',
      whois_rdap: 'unavailable',
      notes: ['URL reputation engines await Phase 6 backend integration.'],
    },
    created_at: '2026-12-09T18:20:00Z',
    is_sample: true,
    saved: false,
  },
];

export const SAMPLE_COMMUNITY_REPORTS: CommunityScamReport[] = [
  {
    id: 'COM-2026-089',
    reported_at: '2026-12-12',
    category: 'message',
    impersonated_brand: 'Vanguard Logistics (Impersonated)',
    channel: 'WhatsApp -> Telegram',
    suspicious_indicator: 'Prepaid task recharge / crypto wallet',
    summary:
      'Unsolicited messages offering $180/day for clicking merchant orders, then asking for USDT deposits to clear negative balance.',
    verdict: 'High Risk',
    corroborations: 14,
    is_sample: true,
  },
  {
    id: 'COM-2026-084',
    reported_at: '2026-12-11',
    category: 'offer_letter',
    impersonated_brand: 'Horizon BioHealth (Impersonated)',
    channel: 'Gmail + PDF Offer Letter',
    suspicious_indicator: 'Refundable $220 training kit fee',
    summary:
      'Forged PDF appointment letter signed by an invented HR director requesting payment to a personal mobile payment handle.',
    verdict: 'High Risk',
    corroborations: 9,
    is_sample: true,
  },
  {
    id: 'COM-2026-079',
    reported_at: '2026-12-08',
    category: 'internship',
    impersonated_brand: 'EduSpark Tech Academy',
    channel: 'LinkedIn DM & Google Form',
    suspicious_indicator: 'Mandatory $45 certificate processing fee',
    summary:
      'Unpaid "guaranteed placement" internship requiring upfront certificate processing fee before mentor assignment.',
    verdict: 'Suspicious',
    corroborations: 6,
    is_sample: true,
  },
];
