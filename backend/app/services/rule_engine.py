from dataclasses import dataclass
import re
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

from app.core.security import sanitize_untrusted_text
from app.core.url_safety import (
    URLSafetyError,
    redact_url_string,
    redact_urls_in_text as shared_redact_urls_in_text,
    validate_url_syntax,
)
from app.schemas.analysis import (
    AnalysisModule,
    EmailAnalysisRequest,
    EvidenceItem,
    ExternalVerificationStatus,
    FlagItem,
    InternshipAnalysisRequest,
    InvestigationReport,
    JobAnalysisRequest,
    MessageAnalysisRequest,
    UrlAnalysisRequest,
    Verdict,
    VerdictKey,
    VerificationState,
)

FREE_WEBMAIL_DOMAINS = {
    "gmail.com",
    "googlemail.com",
    "yahoo.com",
    "yahoo.co.in",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "icloud.com",
    "aol.com",
    "proton.me",
    "protonmail.com",
    "rediffmail.com",
    "yandex.com",
    "gmx.com",
    "mail.com",
}

SUSPICIOUS_TLDS = (".xyz", ".top", ".click", ".tk", ".buzz", ".gq", ".ml", ".cf")
URL_SHORTENER_DOMAINS = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "ow.ly",
        "is.gd",
        "rb.gy",
        "shorturl.at",
        "cutt.ly",
        "rebrand.ly",
        "tiny.cc",
        "buff.ly",
        "goo.gl",
    }
)
URL_SPOOF_HOST_RE = re.compile(
    r"(?:^|\.)(?:verify|secure|login|account-update|kyc|onboarding-pay|hr-verify|pay-deposit)[-a-z0-9]*\.",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"([a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,}))")
URL_RE = re.compile(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})(?:/[^\s]*)?", re.IGNORECASE)
RAW_URL_ANY_RE = re.compile(r"https?://[^\s<>\"'`\])]+", re.IGNORECASE)


@dataclass(frozen=True)
class RuleSpec:
    code: str
    title: str
    severity: str  # low | medium | high | critical
    weight: int
    patterns: tuple[re.Pattern[str], ...]
    explanation: str
    recommendation: str
    modules: tuple[AnalysisModule, ...] | None = None


RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        code="PAY-01",
        title="Advance Fee or Security Deposit Demand",
        severity="critical",
        weight=44,
        patterns=(
            re.compile(
                r"\b(refundable\s+(?:security\s+|workstation\s+|laptop\s+|equipment\s+)?deposit|"
                r"registration\s+fee|training\s+fee|certificate\s+(?:processing\s+|verification\s+)?fee|"
                r"onboarding\s+(?:fee|deposit)|courier\s+fee|software\s+license\s+fee|"
                r"background\s+check\s+fee|joining\s+fee|pay\s+prior\s+to\s+(?:onboarding|starting|training))\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(remit|transfer|pay|send)\s+(?:rs\.?|inr|\$|usd|eur|£)?\s?\d{2,6}\s+"
                r"(?:refundable|deposit|fee|charge|before\s+(?:training|onboarding|joining))\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Requests upfront payment, registration fees, or refundable equipment deposits. "
            "Legitimate employers cover onboarding equipment and administrative costs directly."
        ),
        recommendation="Never pay upfront deposits, training charges, or equipment fees to secure a job or internship.",
    ),
    RuleSpec(
        code="PAY-02",
        title="Irreversible Consumer Payment Rail Requested",
        severity="critical",
        weight=40,
        patterns=(
            re.compile(
                r"\b(zelle|cashapp|cash\s+app|venmo|apple\s+pay|gift\s*card|steam\s+card|"
                r"usdt|trc20|erc20|crypto\s+wallet|bitcoin)\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "References peer-to-peer apps, gift cards, or cryptocurrency wallets, which are "
            "commonly used in recruitment fraud because transactions cannot be easily reversed."
        ),
        recommendation="Reject any hiring request asking for gift cards, crypto transfers, or peer-to-peer app payments.",
    ),
    RuleSpec(
        code="PAY-03",
        title="Prepaid Task-Scam Recharge Pattern",
        severity="critical",
        weight=42,
        patterns=(
            re.compile(
                r"\b(recharge\s+(?:your\s+)?(?:wallet|account|balance)|clear\s+negative\s+balance|"
                r"unlock\s+(?:vip|higher)\s+task|prepaid\s+task|merchant\s+order\s+(?:clicking|rating)|"
                r"rate\s+(?:hotel|app|product)\s+listings?\s+(?:for|to)\s+earn)\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Matches prepaid task-scam scripts where victims perform trivial ratings/clicks and are "
            "later pressured to deposit money to 'unlock' withdrawals or commission tiers."
        ),
        recommendation="Do not engage with task-for-pay offers or deposit funds to unlock pending commissions.",
    ),
    RuleSpec(
        code="INT-01",
        title="Pay-to-Join Internship Trap",
        severity="high",
        weight=34,
        modules=(AnalysisModule.INTERNSHIP,),
        patterns=(
            re.compile(
                r"\b(pay\s+(?:for|to\s+join)\s+(?:this\s+)?internship|"
                r"internship\s+(?:registration|enrollment|training|placement)\s+fee|"
                r"stipend\s+(?:unlocked|paid)\s+after\s+(?:fee|payment|deposit)|"
                r"guaranteed\s+(?:fortune[-\s]?500|mnc)\s+certificate\s+internship)\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Suggests candidates must pay for an internship or certificate processing—a common "
            "predatory or fraudulent internship pattern."
        ),
        recommendation="Legitimate internships compensate or train interns without charging mandatory joining or certificate fees.",
    ),
    RuleSpec(
        code="CMP-01",
        title="Unrealistic Compensation for Minimal Effort",
        severity="high",
        weight=28,
        patterns=(
            re.compile(
                r"(?:\$|usd|rs\.?|inr)\s?\d{3,5}(?:[,\d]*)?\s*(?:/|\s+per\s+|\s+a\s+)"
                r"(?:day|daily|hour|hr|week|weekly)\b.{0,80}\b(?:part[-\s]?time|from\s+phone|from\s+home|"
                r"no\s+experience|simple\s+(?:tasks?|clicks?|typing|data\s+entry))\b",
                re.IGNORECASE | re.DOTALL,
            ),
            re.compile(
                r"\b(?:earn|make)\s+(?:\$|usd)\s?(?:[2-9]\d{2}|[1-9]\d{3,})\s*(?:daily|per\s+day|a\s+day|weekly)\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Advertises unusually high daily or weekly payouts for basic remote work or simple "
            "phone tasks, a common hook used to attract applicants quickly."
        ),
        recommendation="Benchmark the offered pay against standard market rates for the role before sharing personal details.",
    ),
    RuleSpec(
        code="CMP-02",
        title="Guaranteed Hiring or Placement Claim",
        severity="medium",
        weight=16,
        patterns=(
            re.compile(
                r"\b(100%\s+(?:job|placement)\s+guarantee|guaranteed\s+(?:job|placement|income)|"
                r"no\s+experience\s+(?:required|needed)\s+guaranteed)\b",
                re.IGNORECASE,
            ),
        ),
        explanation="Promises guaranteed employment or income regardless of candidate qualification.",
        recommendation="Treat '100% guaranteed job/placement' offers skeptically and verify employer credentials.",
    ),
    RuleSpec(
        code="URG-01",
        title="Coercive Deadline or Artificial Scarcity",
        severity="medium",
        weight=18,
        patterns=(
            re.compile(
                r"\b(within\s+(?:[1-9]|1\d|2[0-4])\s+hours?|offer\s+expires\s+today|"
                r"limited\s+\d+\s+(?:slots|seats)\s+remaining|act\s+immediately\s+or|"
                r"revoked\s+if\s+(?:not\s+)?(?:paid|confirmed))\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Uses tight countdowns or artificial slot scarcity to rush candidates before they can "
            "verify the recruiter or organization independently."
        ),
        recommendation="Pause whenever a recruiter pressures you to pay or sign within hours.",
    ),
    RuleSpec(
        code="URG-02",
        title="Hiring Process Bypassed (No Interview)",
        severity="high",
        weight=25,
        patterns=(
            re.compile(
                r"\b(no\s+interview\s+(?:required|needed)|selected\s+without\s+(?:an?\s+)?interview|"
                r"instant\s+(?:job\s+)?offer|direct\s+appointment\s+without\s+(?:an?\s+)?interview)\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Claims selection without any live interview or technical screening, which is rare for "
            "legitimate salaried roles."
        ),
        recommendation="Verify the hiring process directly via the company's official careers page.",
    ),
    RuleSpec(
        code="CNT-01",
        title="Off-Platform Messaging Funnel",
        severity="medium",
        weight=18,
        patterns=(
            re.compile(
                r"\b(reply\s+yes\s+to\s+(?:receive|join)|contact\s+(?:our\s+)?(?:telegram|whatsapp)\s+"
                r"(?:mentor|manager|hr|desk)|move\s+to\s+telegram|t\.me/|wa\.me/)\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Redirects candidates away from verified corporate portals or email into informal "
            "WhatsApp/Telegram chats with anonymous 'mentors'."
        ),
        recommendation="Keep recruitment communication inside official corporate email or verified job platforms.",
    ),
    RuleSpec(
        code="PII-01",
        title="Premature Sensitive Identity or Banking Request",
        severity="high",
        weight=26,
        patterns=(
            re.compile(
                r"\b(send\s+(?:a\s+)?(?:copy|scan|photo)\s+of\s+(?:your\s+)?(?:passport|ssn|aadhaar|pan\s+card|id)|"
                r"bank\s+(?:account|routing)\s+(?:number|details)|credit\s+card\s+details|share\s+(?:your\s+)?otp|cvv)\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Requests sensitive government ID scans, banking routing numbers, or OTP/card details "
            "before formal employment verification."
        ),
        recommendation="Do not transmit passport scans, tax IDs, banking details, or OTPs prior to verified onboarding.",
    ),
    RuleSpec(
        code="EML-02",
        title="Failed Email Authentication Header Indicator",
        severity="high",
        weight=26,
        modules=(AnalysisModule.EMAIL,),
        patterns=(
            re.compile(r"\b(spf\s*=\s*(?:fail|softfail)|dkim\s*=\s*fail|dmarc\s*=\s*fail)\b", re.IGNORECASE),
        ),
        explanation=(
            "Submitted email headers contain explicit SPF, DKIM, or DMARC failure markers, which "
            "can indicate sender spoofing."
        ),
        recommendation="Treat emails with failing SPF/DKIM/DMARC authentication as potential spoofing attempts.",
    ),
    RuleSpec(
        code="OFR-PAY-01",
        title="Suspicious Offer-Letter Equipment Purchase or Personal Account Payment",
        severity="critical",
        weight=38,
        modules=(AnalysisModule.OFFER_LETTER,),
        patterns=(
            re.compile(
                r"\b(?:buy|purchase|order)\s+(?:your\s+|own\s+|the\s+(?:company\s+)?)?"
                r"(?:laptop|macbook|equipment|workstation|software)\s+"
                r"(?:from|via|using|through)\s+(?:our\s+)?(?:approved\s+|authorized\s+|designated\s+|company\s+)?"
                r"(?:vendor|supplier|portal|link)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:transfer|wire|deposit|send|pay)\s+(?:the\s+|a\s+)?(?:funds?|money|amount|fee|payment|(?:security\s+)?deposit)?\s*"
                r"(?:to|into)\s+(?:a\s+|an\s+|our\s+)?(?:personal|individual|(?:hr|hiring)\s+(?:manager'?s?|lead'?s?|executive'?s?)?|recruiter'?s?|private)\s+(?:bank\s+)?account\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:document\s+verification\s+fee|security\s+deposit(?:\s+fee)?\s+of\s+(?:rs\.?|inr|\$|usd|eur|£)?\s?\d{2,6})\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:deposit|cash)\s+(?:the\s+)?(?:company\s+|mobile\s+)?check\s+(?:and\s+)?(?:send|wire|transfer|pay|refund)\b",
                re.IGNORECASE,
            ),
        ),
        explanation=(
            "Offer letter instructs purchasing equipment through a designated vendor, depositing checks to wire funds, "
            "or transferring money to a personal account—classic appointment-letter payment scams."
        ),
        recommendation="Legitimate employers procure onboarding equipment directly and never ask candidates to pay vendors or personal bank accounts.",
    ),
    RuleSpec(
        code="OFR-EMP-01",
        title="Suspicious Hiring Speed or Implausible No-Experience Offer Terms",
        severity="high",
        weight=24,
        modules=(AnalysisModule.OFFER_LETTER,),
        patterns=(
            re.compile(
                r"\b(?:no\s+(?:prior\s+)?experience\s+(?:required|needed)|entry[-\s]?level)\b.{0,120}"
                r"(?:\$|usd)\s?(?:[89]\d,\d{3}|[1-9]\d{2},\d{3}(?:\s*/|\s+per|\s+a)?\s*(?:yr|year|annum)|"
                r"(?:[6-9]\d{3}|[1-9]\d{4})(?:\s*/|\s+per|\s+a)?\s*(?:mo|month))\b",
                re.IGNORECASE | re.DOTALL,
            ),
            re.compile(
                r"\b(?:sign\s+and\s+return|confirm\s+acceptance|accept\s+(?:this\s+)?offer|reply)\s+within\s+(?:[1-9]|1[0-2]|24)\s+hours?\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:unconditional\s+(?:job\s+|appointment\s+)?offer|bypassed?\s+(?:interview|technical\s+round)|"
                r"guaranteed\s+(?:employment|job|placement).{0,40}no\s+interview)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        explanation=(
            "Pairs minimal qualification claims or compressed acceptance countdowns with disproportionately "
            "high compensation or abrupt appointment terms."
        ),
        recommendation="Confirm role compensation, hiring stages, and acceptance deadlines through official company HR contacts.",
    ),
    RuleSpec(
        code="OFR-PII-01",
        title="Sensitive Credential Request or Insecure Document Channel",
        severity="high",
        weight=28,
        modules=(AnalysisModule.OFFER_LETTER,),
        patterns=(
            re.compile(
                r"\b(?:online\s+banking\s+password|banking\s+(?:pin|password)|net\s*banking\s+(?:pin|password)|debit\s+card\s+pin|atm\s+pin|upi\s+pin|login\s+password)\b",
                re.IGNORECASE,
            ),
            re.compile(
                r"\b(?:send|submit|forward|upload|share)\s+(?:your\s+)?(?:signed\s+offer|id|passport|ssn|tax|bank\s+details|banking\s+(?:pin|details)|pin|otp|kyc|aadhaar|pan|documents?)\b.{0,80}"
                r"\b(?:whatsapp|telegram|@gmail\.com|@yahoo\.com|@hotmail\.com|@outlook\.com)\b",
                re.IGNORECASE | re.DOTALL,
            ),
        ),
        explanation=(
            "Requests banking PINs/passwords or directs candidates to transmit sensitive identity or banking documents "
            "via chat apps or free webmail accounts."
        ),
        recommendation="Never share banking passwords or PINs, and submit onboarding paperwork only inside verified employer HR portals.",
    ),
)


def _extract_excerpt(
    text: str,
    start: int,
    end: int,
    pad: int = 40,
    *,
    redact_query_params: bool = False,
) -> str:
    lo = max(0, start - pad)
    hi = min(len(text), end + pad)
    if redact_query_params:
        # Backtrack/advance to whitespace boundaries so touching URLs preserve their scheme
        # before redaction runs, preventing truncated slices like "...org/path?token=SECRET".
        min_lo = max(0, lo - 512)
        while lo > min_lo and not text[lo - 1].isspace():
            lo -= 1
        max_hi = min(len(text), hi + 512)
        while hi < max_hi and not text[hi].isspace():
            hi += 1
    raw_window = text[lo:hi]
    if redact_query_params:
        raw_window = shared_redact_urls_in_text(raw_window, redact_query_params=True)
    snippet = raw_window.replace("\n", " ").strip()
    if lo > 0:
        snippet = "..." + snippet
    if hi < len(text):
        snippet = snippet + "..."
    return snippet[:300]


def _extract_email_domains(text: str) -> list[tuple[str, str]]:
    """Return list of (full_email, lowercase_domain) extracted from untrusted text."""
    return [(m.group(1), m.group(2).lower()) for m in EMAIL_RE.finditer(text)]


def _extract_url_domains(text: str) -> list[str]:
    return [m.group(1).lower() for m in URL_RE.finditer(text)]


def _redact_url_for_rule_output(raw_url: str, *, redact_query_params: bool) -> str:
    """Format a URL for rule excerpts/previews without leaking credentials or non-retained queries."""
    cleaned = sanitize_untrusted_text(raw_url, max_length=1024)
    return redact_url_string(
        cleaned,
        strip_all_query_params=redact_query_params,
        max_length=1024,
    )


def _is_shortener_host(hostname: str) -> bool:
    host = hostname.lower().rstrip(".")
    return host in URL_SHORTENER_DOMAINS or any(
        host.endswith(f".{dom}") for dom in URL_SHORTENER_DOMAINS
    )


def _score_to_verdict(score: int) -> tuple[Verdict, VerdictKey]:
    if score >= 70:
        return Verdict.HIGH_RISK, VerdictKey.FAKE
    if score >= 35:
        return Verdict.SUSPICIOUS, VerdictKey.SUSPICIOUS
    return Verdict.LIKELY_GENUINE, VerdictKey.LIKELY_GENUINE


def _redact_urls_in_text(raw_text: str, *, redact_query_params: bool) -> str:
    if not raw_text:
        return ""
    if not redact_query_params:
        return raw_text
    return shared_redact_urls_in_text(raw_text, redact_query_params=True)


def sanitize_report_urls(report: InvestigationReport) -> InvestigationReport:
    """Scrub embedded credentials, sensitive path segments, and queries from report fields."""
    return report.model_copy(
        update={
            "title": shared_redact_urls_in_text(report.title, redact_query_params=True)[:240],
            "subject_preview": shared_redact_urls_in_text(
                report.subject_preview,
                redact_query_params=True,
            )[:240],
            "reasons": [
                shared_redact_urls_in_text(reason, redact_query_params=True)
                for reason in report.reasons
            ],
            "trust_indicators": [
                shared_redact_urls_in_text(indicator, redact_query_params=True)
                for indicator in report.trust_indicators
            ],
            "red_flags": [
                flag.model_copy(
                    update={
                        "explanation": shared_redact_urls_in_text(
                            flag.explanation,
                            redact_query_params=True,
                        ),
                        "evidence_excerpt": (
                            shared_redact_urls_in_text(
                                flag.evidence_excerpt,
                                redact_query_params=True,
                            )
                            if flag.evidence_excerpt is not None
                            else None
                        ),
                    }
                )
                for flag in report.red_flags
            ],
            "evidence": [
                ev.model_copy(
                    update={
                        "summary": shared_redact_urls_in_text(
                            ev.summary,
                            redact_query_params=True,
                        ),
                        "excerpt": shared_redact_urls_in_text(
                            ev.excerpt,
                            redact_query_params=True,
                        ),
                    }
                )
                for ev in report.evidence
            ],
        }
    )


def _run_common_rules(
    *,
    module: AnalysisModule,
    title: str,
    combined_text: str,
    contact_fields: list[str],
    email_headers_text: str = "",
    sender_email: str | None = None,
    reply_to_email: str | None = None,
    url_targets: list[str] | None = None,
    redact_query_params: bool = False,
) -> InvestigationReport:
    flags: list[FlagItem] = []
    evidence: list[EvidenceItem] = []
    reasons: list[str] = []
    recommendations: list[str] = []
    trust_indicators: list[str] = []
    score = 0
    has_critical = False
    exhibit_num = 1

    def add_flag(
        code: str,
        flag_title: str,
        severity: str,
        weight: int,
        explanation: str,
        recommendation: str,
        excerpt: str | None = None,
    ) -> None:
        nonlocal score, has_critical, exhibit_num
        if any(f.code == code for f in flags):
            return
        score += weight
        if severity == "critical":
            has_critical = True
        flags.append(
            FlagItem(
                code=code,
                title=flag_title,
                severity=severity,
                explanation=explanation,
                evidence_excerpt=excerpt,
            )
        )
        reasons.append(f"[{code}] {flag_title}: {explanation}")
        if recommendation not in recommendations:
            recommendations.append(recommendation)
        evidence.append(
            EvidenceItem(
                exhibit_code=f"EXH-{exhibit_num:02d}",
                source="Rule Engine (Phase 4)",
                summary=flag_title,
                excerpt=excerpt,
            )
        )
        exhibit_num += 1

    # 1. Pattern rules across combined untrusted text
    for spec in RULES:
        if spec.modules is not None and module not in spec.modules:
            continue
        for pat in spec.patterns:
            match = pat.search(combined_text)
            if match:
                excerpt = _extract_excerpt(
                    combined_text,
                    match.start(),
                    match.end(),
                    redact_query_params=redact_query_params,
                )
                add_flag(
                    spec.code,
                    spec.title,
                    spec.severity,
                    spec.weight,
                    spec.explanation,
                    spec.recommendation,
                    excerpt=excerpt,
                )
                break

    # 2. Check free consumer webmail domains in contact fields & text
    contact_blob = " ".join(c for c in contact_fields if c)
    found_emails = _extract_email_domains(f"{contact_blob}\n{combined_text}")
    free_emails = [(addr, dom) for addr, dom in found_emails if dom in FREE_WEBMAIL_DOMAINS]
    if free_emails:
        sample_addr, sample_dom = free_emails[0]
        add_flag(
            "DOM-01",
            "Unofficial Free-Webmail Recruiter Address",
            "high",
            24,
            f"Uses consumer webmail domain '{sample_dom}' instead of an official organization domain.",
            "Verify whether the claimed organization actually communicates from its official corporate domain.",
            excerpt=sample_addr,
        )

    # 3. Email Reply-To / From domain mismatch check (for Email, Document EML, and Offer-Letter EML)
    if module == AnalysisModule.EMAIL or (
        module in (AnalysisModule.DOCUMENT, AnalysisModule.OFFER_LETTER)
        and (sender_email or reply_to_email or email_headers_text)
    ):
        from_candidates = _extract_email_domains(sender_email or "")
        reply_candidates = _extract_email_domains(reply_to_email or "")
        if not reply_candidates and email_headers_text:
            m_reply = re.search(r"^Reply-To:\s*(.+)$", email_headers_text, re.IGNORECASE | re.MULTILINE)
            if m_reply:
                reply_candidates = _extract_email_domains(m_reply.group(1))
        if not reply_candidates:
            m_body_reply = re.search(r"Reply-To:\s*(.+)$", combined_text, re.IGNORECASE | re.MULTILINE)
            if m_body_reply:
                reply_candidates = _extract_email_domains(m_body_reply.group(1))

        if from_candidates and reply_candidates:
            from_addr, from_dom = from_candidates[0]
            rep_addr, rep_dom = reply_candidates[0]
            if from_dom != rep_dom:
                add_flag(
                    "EML-01",
                    "From and Reply-To Domain Mismatch",
                    "high",
                    28,
                    f"Sender domain '{from_dom}' differs from Reply-To domain '{rep_dom}', a frequent impersonation signal.",
                    "Do not reply or send documents until you verify the recruiter via the company's official website.",
                    excerpt=f"From: {from_addr} | Reply-To: {rep_addr}",
                )

        if module in (AnalysisModule.DOCUMENT, AnalysisModule.OFFER_LETTER) and email_headers_text:
            eml_spec = next((r for r in RULES if r.code == "EML-02"), None)
            if eml_spec is not None:
                for pat in eml_spec.patterns:
                    m_auth = pat.search(email_headers_text)
                    if m_auth:
                        add_flag(
                            eml_spec.code,
                            eml_spec.title,
                            eml_spec.severity,
                            eml_spec.weight,
                            eml_spec.explanation,
                            eml_spec.recommendation,
                            excerpt=_extract_excerpt(email_headers_text, m_auth.start(), m_auth.end()),
                        )
                        break

    # 4. Suspicious URL TLD or career-lookalike patterns in text
    url_domains = _extract_url_domains(combined_text)
    suspect_urls = [
        d for d in url_domains if d.endswith(SUSPICIOUS_TLDS) or d.startswith("careers-")
    ]
    if suspect_urls:
        add_flag(
            "IMP-01",
            "Suspicious or Lookalike Domain Pattern in Text",
            "medium",
            18,
            f"Contains link domain '{suspect_urls[0]}' with a high-risk TLD or lookalike prefix.",
            "Inspect the URL carefully and avoid entering credentials or personal data on unverified portals.",
            excerpt=suspect_urls[0],
        )

    # 4b. Dedicated structured URL heuristics (runs across every submitted or embedded URL)
    if module in (AnalysisModule.URL, AnalysisModule.DOCUMENT, AnalysisModule.OFFER_LETTER) and url_targets:
        all_https = True
        for raw_target in url_targets:
            safe_excerpt = _redact_url_for_rule_output(
                raw_target,
                redact_query_params=redact_query_params,
            )
            try:
                parsed_url = validate_url_syntax(raw_target)
            except URLSafetyError as exc:
                all_https = False
                add_flag(
                    "URL-SSRF-SYNTAX",
                    "Unsafe or Malformed URL Rejected",
                    "high",
                    40,
                    f"Submitted URL failed pre-connection safety rules: {exc}",
                    "Do not open links pointing to localhost, private networks, or unsupported protocols.",
                    excerpt=safe_excerpt,
                )
                continue

            if parsed_url.scheme == "http":
                all_https = False
                add_flag(
                    "URL-01",
                    "Unencrypted HTTP Recruitment URL",
                    "medium",
                    18,
                    "Uses plaintext HTTP instead of HTTPS encryption, exposing candidate submissions to interception.",
                    "Do not enter login credentials or personal documents over unencrypted HTTP links.",
                    excerpt=safe_excerpt,
                )

            if parsed_url.is_ip_literal:
                all_https = False
                add_flag(
                    "URL-02",
                    "Direct IP Address URL Instead of Corporate Domain",
                    "high",
                    30,
                    "Links directly to a raw IP address instead of a registered company domain, commonly used to evade reputation filters.",
                    "Legitimate employers host job portals on official named domains, not raw IP links.",
                    excerpt=safe_excerpt,
                )

            if any(label.startswith("xn--") for label in parsed_url.hostname.split(".")):
                all_https = False
                add_flag(
                    "URL-03",
                    "Punycode / IDN Lookalike Domain Indicator",
                    "high",
                    30,
                    f"Contains an internationalized Punycode domain ('{parsed_url.hostname}') that may mimic visually similar characters.",
                    "Verify the domain spelling carefully via official bookmarks or WHOIS/RDAP records.",
                    excerpt=safe_excerpt,
                )

            if _is_shortener_host(parsed_url.hostname):
                all_https = False
                add_flag(
                    "URL-04",
                    "Opaque URL Shortener / Redirector",
                    "medium",
                    20,
                    f"Uses URL shortener '{parsed_url.hostname}' to mask the true destination server.",
                    "Verify where shortened recruitment links actually land before signing in or sharing files.",
                    excerpt=safe_excerpt,
                )

            if not parsed_url.is_ip_literal and URL_SPOOF_HOST_RE.search(parsed_url.hostname):
                add_flag(
                    "URL-05",
                    "Credential / Verification Lookalike Host Pattern",
                    "medium",
                    24,
                    f"Host '{parsed_url.hostname}' uses phishing-style verification/login prefixes.",
                    "Navigate to your employer's known official careers domain rather than following emailed verification links.",
                    excerpt=safe_excerpt,
                )

        if all_https and not any(f.code.startswith(("URL-", "IMP-")) for f in flags):
            trust_indicators.append(
                "Submitted URL(s) use HTTPS with standard DNS hostnames (still requires external reputation and domain verification)."
            )

    # 5. Message platform off-platform note
    if module == AnalysisModule.MESSAGE and re.search(
        r"\b(whatsapp|telegram|sms)\b", contact_blob, re.IGNORECASE
    ) and not flags:
        trust_indicators.append(
            "No direct advance-fee or task-scam keywords matched, though unsolicited messaging apps still require caution."
        )

    # 6. Modest positive heuristic signals (never guarantee legitimacy)
    if re.search(
        r"\b(technical\s+interview|panel\s+interview|hiring\s+manager\s+interview|coding\s+assessment)\b",
        combined_text,
        re.IGNORECASE,
    ):
        trust_indicators.append(
            "Mentions a structured interview or assessment stage (not proof of legitimacy on its own)."
        )
        score = max(0, score - 6)

    non_free_emails = [(addr, dom) for addr, dom in found_emails if dom not in FREE_WEBMAIL_DOMAINS]
    if non_free_emails and not free_emails:
        trust_indicators.append(
            f"Uses non-free email domain '{non_free_emails[0][1]}' (domain ownership not yet verified externally)."
        )
        score = max(0, score - 5)

    if not flags:
        trust_indicators.append(
            "No rule-based advance-fee, coercion, or task-scam triggers matched in submitted text."
        )
        reasons.append(
            "No deterministic fraud red flags matched, though absence of rule triggers does not confirm company legitimacy."
        )
        recommendations.append(
            "Independently confirm the role on the employer's official careers page before sharing sensitive documents."
        )

    score = max(0, min(100, score))
    if has_critical:
        score = max(score, 72)

    verdict, verdict_key = _score_to_verdict(score)

    preview_input = (
        shared_redact_urls_in_text(combined_text[:2000], redact_query_params=True)
        if redact_query_params
        else combined_text
    )
    preview_source = sanitize_untrusted_text(preview_input, max_length=240).replace("\n", " ")
    subject_preview = (preview_source[:220] + "...") if len(preview_source) > 220 else preview_source

    evidence.append(
        EvidenceItem(
            exhibit_code=f"EXH-{exhibit_num:02d}",
            source="External Verification (Pending Phase 6)",
            summary="Company identity, domain age, and link reputation were not externally verified in Phase 4.",
            excerpt="Status: UNAVAILABLE — Safe Browsing, VirusTotal, and WHOIS/RDAP run in Phase 6.",
        )
    )

    report = InvestigationReport(
        case_id=f"JG-{uuid4().hex[:8].upper()}",
        module=module,
        title=title,
        subject_preview=subject_preview,
        deterministic_risk_score=score,
        risk_score=score,
        scoring_formula="deterministic_rule_score",
        verdict=verdict,
        verdict_key=verdict_key,
        analysis_mode="rule_based_only",
        reasons=reasons,
        red_flags=flags,
        trust_indicators=trust_indicators,
        evidence=evidence,
        ai_explanation=(
            "Rule-Based Assessment (Phase 4): Findings above come solely from deterministic fraud "
            "pattern rules applied to untrusted submission text. Contextual AI reasoning (Phase 5) "
            "and external reputation checks (Phase 6) have not been executed."
        ),
        recommendations=recommendations,
        recommended_precautions=recommendations,
        external_verification=ExternalVerificationStatus(
            google_safe_browsing=VerificationState.UNAVAILABLE,
            virustotal=VerificationState.UNAVAILABLE,
            whois_rdap=VerificationState.UNAVAILABLE,
            notes=[
                "Phase 4 runs deterministic rules only; company verification and URL reputation checks are not active yet."
            ],
        ),
    )
    return sanitize_report_urls(report) if redact_query_params else report


def analyze_job_submission(
    req: JobAnalysisRequest,
    *,
    redact_query_params: bool = False,
) -> InvestigationReport:
    title_raw = sanitize_untrusted_text(req.title or "", 160)
    company = sanitize_untrusted_text(req.company_name or "", 120)
    contact = sanitize_untrusted_text(req.recruiter_contact or "", 180)
    salary = sanitize_untrusted_text(req.salary_text or "", 100)
    body = sanitize_untrusted_text(req.content, 25000)

    display_title = title_raw or (f"Job Listing — {company}" if company else "Job Listing Inspection")
    combined = "\n".join(p for p in (title_raw, company, salary, contact, body) if p)
    return _run_common_rules(
        module=AnalysisModule.JOB,
        title=display_title[:240],
        combined_text=combined,
        contact_fields=[contact],
        redact_query_params=redact_query_params,
    )


def analyze_internship_submission(
    req: InternshipAnalysisRequest,
    *,
    redact_query_params: bool = False,
) -> InvestigationReport:
    title_raw = sanitize_untrusted_text(req.title or "", 160)
    org = sanitize_untrusted_text(req.organization_name or "", 120)
    contact = sanitize_untrusted_text(req.recruiter_contact or "", 180)
    stipend = sanitize_untrusted_text(req.stipend_text or "", 100)
    body = sanitize_untrusted_text(req.content, 25000)

    display_title = title_raw or (f"Internship — {org}" if org else "Internship Offer Inspection")
    combined = "\n".join(p for p in (title_raw, org, stipend, contact, body) if p)
    return _run_common_rules(
        module=AnalysisModule.INTERNSHIP,
        title=display_title[:240],
        combined_text=combined,
        contact_fields=[contact],
        redact_query_params=redact_query_params,
    )


def analyze_message_submission(
    req: MessageAnalysisRequest,
    *,
    redact_query_params: bool = False,
) -> InvestigationReport:
    title_raw = sanitize_untrusted_text(req.title or "", 160)
    platform = sanitize_untrusted_text(req.platform, 40) or "Messaging App"
    sender = sanitize_untrusted_text(req.sender_handle or "", 140)
    body = sanitize_untrusted_text(req.content, 15000)

    display_title = title_raw or f"{platform} Recruitment Message Inspection"
    combined = "\n".join(p for p in (title_raw, platform, sender, body) if p)
    return _run_common_rules(
        module=AnalysisModule.MESSAGE,
        title=display_title[:240],
        combined_text=combined,
        contact_fields=[platform, sender],
        redact_query_params=redact_query_params,
    )


def analyze_email_submission(
    req: EmailAnalysisRequest,
    *,
    redact_query_params: bool = False,
) -> InvestigationReport:
    subject = sanitize_untrusted_text(req.subject or "", 200)
    sender = sanitize_untrusted_text(req.sender_email or "", 180)
    reply_to = sanitize_untrusted_text(req.reply_to_email or "", 180)
    headers = sanitize_untrusted_text(req.raw_headers or "", 10000)
    body = sanitize_untrusted_text(req.content, 25000)

    display_title = subject or "Recruitment Email Inspection"
    combined = "\n".join(p for p in (subject, sender, reply_to, headers, body) if p)
    return _run_common_rules(
        module=AnalysisModule.EMAIL,
        title=display_title[:240],
        combined_text=combined,
        contact_fields=[sender, reply_to],
        email_headers_text=headers,
        sender_email=sender,
        reply_to_email=reply_to,
        redact_query_params=redact_query_params,
    )


def analyze_url_submission(
    req: UrlAnalysisRequest,
    *,
    redact_query_params: bool = False,
) -> InvestigationReport:
    """Run deterministic URL syntax/structure rules across primary and additional URLs plus context notes."""
    raw_urls = [req.url, *req.additional_urls]
    safe_urls = [
        _redact_url_for_rule_output(u, redact_query_params=redact_query_params)
        for u in raw_urls
    ]
    title_raw = sanitize_untrusted_text(req.title or "", 160)
    notes = sanitize_untrusted_text(req.context_notes or "", 15000)

    primary_host = ""
    try:
        primary_host = urlsplit(raw_urls[0]).hostname or ""
    except ValueError:
        primary_host = ""

    default_title = (
        f"URL Inspection — {primary_host}" if primary_host else "Suspicious URL Investigation"
    )
    if len(raw_urls) > 1 and not title_raw:
        default_title = f"{default_title} (+{len(raw_urls) - 1} more)"
    display_title = title_raw or default_title

    urls_block = "\n".join(safe_urls)
    combined = "\n".join(p for p in (title_raw, urls_block, notes) if p)
    return _run_common_rules(
        module=AnalysisModule.URL,
        title=display_title[:240],
        combined_text=combined,
        contact_fields=[],
        url_targets=raw_urls,
        redact_query_params=redact_query_params,
    )


def analyze_document_submission(
    *,
    title: str | None,
    safe_filename: str,
    file_type: str,
    extraction_status: str,
    extracted_text: str,
    document_metadata: dict[str, Any],
    extracted_urls: list[str],
    warnings: list[str],
    page_count: int | None = None,
    context_notes: str | None = None,
    redact_query_params: bool = False,
) -> InvestigationReport:
    """Analyze extracted document text, metadata, and embedded URLs deterministically."""
    title_raw = sanitize_untrusted_text(title or "", 160)
    notes_raw = sanitize_untrusted_text(context_notes or "", 15000)
    clean_text = _redact_urls_in_text(
        sanitize_untrusted_text(extracted_text, 25000),
        redact_query_params=redact_query_params,
    )
    safe_urls = [
        _redact_url_for_rule_output(u, redact_query_params=redact_query_params)
        for u in extracted_urls
    ]

    sender_email = sanitize_untrusted_text(str(document_metadata.get("from") or ""), 200) or None
    reply_to_email = sanitize_untrusted_text(str(document_metadata.get("reply_to") or ""), 200) or None
    return_path = sanitize_untrusted_text(str(document_metadata.get("return_path") or ""), 200) or None
    doc_subject = sanitize_untrusted_text(str(document_metadata.get("subject") or ""), 200) or None
    doc_author = sanitize_untrusted_text(str(document_metadata.get("author") or ""), 160) or None

    email_headers_lines = []
    if file_type == "eml":
        for hdr_key, hdr_label in (
            ("from", "From"),
            ("reply_to", "Reply-To"),
            ("return_path", "Return-Path"),
            ("authentication_results", "Authentication-Results"),
            ("received_spf", "Received-SPF"),
        ):
            val = sanitize_untrusted_text(str(document_metadata.get(hdr_key) or ""), 600)
            if val:
                email_headers_lines.append(f"{hdr_label}: {val}")
    email_headers_text = "\n".join(email_headers_lines)

    default_label = "Image OCR" if file_type == "image" else f"{file_type.upper()} Document"
    default_title = doc_subject or f"{default_label} — {safe_filename}"
    display_title = (title_raw or default_title)[:240]

    contact_fields = [c for c in (sender_email, reply_to_email, return_path, doc_author) if c]
    urls_block = "\n".join(safe_urls)
    notes_clean = _redact_urls_in_text(notes_raw, redact_query_params=redact_query_params)

    combined = "\n".join(
        part
        for part in (
            title_raw,
            doc_subject,
            email_headers_text,
            clean_text,
            urls_block,
            notes_clean,
        )
        if part
    )

    report = _run_common_rules(
        module=AnalysisModule.DOCUMENT,
        title=display_title,
        combined_text=combined,
        contact_fields=contact_fields,
        email_headers_text=email_headers_text,
        sender_email=sender_email,
        reply_to_email=reply_to_email,
        url_targets=extracted_urls,
        redact_query_params=redact_query_params,
    )

    doc_excerpt_parts = [f"status={extraction_status}"]
    if page_count is not None:
        doc_excerpt_parts.append(f"pages={page_count}")
    if document_metadata.get("ocr_used"):
        ocr_eng = sanitize_untrusted_text(str(document_metadata.get("ocr_engine") or "local"), 40)
        doc_excerpt_parts.append(f"ocr_used=True ({ocr_eng})")
    doc_excerpt_parts.append(f"urls_found={len(extracted_urls)}")
    if warnings:
        doc_excerpt_parts.append(f"warnings={'; '.join(warnings[:2])}")

    doc_exhibit = EvidenceItem(
        exhibit_code="EXH-DOC",
        source="Document Parser (Phase 6)",
        summary=f"Extracted untrusted {file_type.upper()} content from '{safe_filename}'.",
        excerpt=sanitize_untrusted_text(" | ".join(doc_excerpt_parts), max_length=900),
    )

    existing_non_pending = [
        ev for ev in report.evidence if ev.source != "External Verification (Pending Phase 6)"
    ]
    pending_ex = [
        ev for ev in report.evidence if ev.source == "External Verification (Pending Phase 6)"
    ]
    reordered = [doc_exhibit, *existing_non_pending, *pending_ex]
    re_numbered = [
        ev.model_copy(update={"exhibit_code": f"EXH-{idx:02d}"})
        for idx, ev in enumerate(reordered, start=1)
    ]
    updated_doc_report = report.model_copy(update={"evidence": re_numbered})
    return sanitize_report_urls(updated_doc_report) if redact_query_params else updated_doc_report


_ANNUAL_SALARY_RE = re.compile(
    r"(?:\$|usd)\s?(\d{2,3}(?:,\d{3})+|\d{4,6})(?:\.\d{1,2})?\s*(?:/|\s*per\s*|\s*a\s*)?(yr|year|annum|mo|month)\b",
    re.IGNORECASE,
)
_POSITION_RE = re.compile(
    r"\b(?:position|role|job\s+title|designation|appointed\s+as|offer\s+for)\b\s*[:\-]?\s*([^\n]{3,80})",
    re.IGNORECASE,
)
_COMPENSATION_PRESENCE_RE = re.compile(
    r"(?:\$|usd|rs\.?|inr|eur|£)\s?\d[\d,]*(?:\.\d{1,2})?|\b(?:salary|stipend|compensation|remuneration|ctc|annual\s+pay)\b",
    re.IGNORECASE,
)
_JOINING_DATE_RE = re.compile(
    r"\b(?:start\s+date|joining\s+date|date\s+of\s+joining|effective\s+(?:from|date)|commenc(?:e|ing)\s+on)\b|"
    r"\b(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2},?\s+20\d{2}\b",
    re.IGNORECASE,
)
_ORG_HEADER_RE = re.compile(
    r"^(?:company|organization|employer|on\s+behalf\s+of)\s*:\s*([A-Za-z0-9&.,'() -]{3,80})$",
    re.IGNORECASE | re.MULTILINE,
)


def extract_offer_letter_signals(
    *,
    extracted_text: str,
    document_metadata: dict[str, Any],
    claimed_company: str | None = None,
    recruiter_email: str | None = None,
    offered_compensation: str | None = None,
) -> dict[str, Any]:
    """Extract lightweight, non-sensitive structural cues from an uploaded offer letter."""
    combined_comp_source = "\n".join(p for p in (extracted_text, offered_compensation or "") if p)
    normalized_annual_salaries: list[float] = []
    for match in _ANNUAL_SALARY_RE.finditer(combined_comp_source):
        raw_num = match.group(1).replace(",", "")
        unit = match.group(2).lower()
        try:
            val = float(raw_num)
        except ValueError:
            continue
        if val <= 0:
            continue
        annualized = val * 12.0 if unit in ("mo", "month") else val
        normalized_annual_salaries.append(annualized)

    emails = _extract_email_domains(
        "\n".join(
            str(p)
            for p in (
                extracted_text,
                document_metadata.get("from") or "",
                document_metadata.get("reply_to") or "",
                recruiter_email or "",
            )
            if p
        )
    )
    corp_domains: list[str] = []
    free_domains: list[str] = []
    for _addr, dom in emails:
        if dom in FREE_WEBMAIL_DOMAINS:
            if dom not in free_domains:
                free_domains.append(dom)
        elif dom not in corp_domains:
            corp_domains.append(dom)

    org_mentions = [
        sanitize_untrusted_text(m.group(1), 80)
        for m in _ORG_HEADER_RE.finditer(extracted_text)
        if m.group(1).strip()
    ]

    position_match = _POSITION_RE.search(extracted_text)
    has_position = bool(position_match)
    has_compensation = bool(_COMPENSATION_PRESENCE_RE.search(combined_comp_source))
    has_joining_date = bool(_JOINING_DATE_RE.search(extracted_text))
    has_company_or_contact = bool(
        (claimed_company and claimed_company.strip())
        or org_mentions
        or corp_domains
        or document_metadata.get("author")
    )

    missing_elements: list[str] = []
    if not has_position:
        missing_elements.append("role/position")
    if not has_compensation:
        missing_elements.append("compensation")
    if not has_joining_date:
        missing_elements.append("joining/start date")
    if not has_company_or_contact:
        missing_elements.append("company identity/address")

    return {
        "has_position": has_position,
        "has_compensation": has_compensation,
        "has_joining_date": has_joining_date,
        "has_company_or_contact": has_company_or_contact,
        "missing_elements": missing_elements,
        "corporate_domains": corp_domains,
        "free_webmail_domains": free_domains,
        "annualized_salaries": normalized_annual_salaries,
        "org_header_mentions": org_mentions[:4],
    }


def analyze_offer_letter_submission(
    *,
    title: str | None,
    safe_filename: str,
    file_type: str,
    extraction_status: str,
    extracted_text: str,
    document_metadata: dict[str, Any],
    extracted_urls: list[str],
    warnings: list[str],
    page_count: int | None = None,
    claimed_company: str | None = None,
    recruiter_email: str | None = None,
    offered_compensation: str | None = None,
    context_notes: str | None = None,
    redact_query_params: bool = False,
) -> tuple[InvestigationReport, dict[str, Any]]:
    """Run dedicated offer-letter analysis combining document, URL, and identity integrity checks."""
    title_raw = sanitize_untrusted_text(title or "", 160)
    company_clean = sanitize_untrusted_text(claimed_company or "", 160) or None
    recruiter_clean = sanitize_untrusted_text(recruiter_email or "", 200) or None
    comp_clean = sanitize_untrusted_text(offered_compensation or "", 120) or None
    notes_raw = sanitize_untrusted_text(context_notes or "", 15000)

    clean_text = _redact_urls_in_text(
        sanitize_untrusted_text(extracted_text, 25000),
        redact_query_params=redact_query_params,
    )
    safe_urls = [
        _redact_url_for_rule_output(u, redact_query_params=redact_query_params)
        for u in extracted_urls
    ]

    sender_email = sanitize_untrusted_text(str(document_metadata.get("from") or ""), 200) or None
    reply_to_email = sanitize_untrusted_text(str(document_metadata.get("reply_to") or ""), 200) or None
    return_path = sanitize_untrusted_text(str(document_metadata.get("return_path") or ""), 200) or None
    doc_subject = sanitize_untrusted_text(str(document_metadata.get("subject") or ""), 200) or None
    doc_author = sanitize_untrusted_text(str(document_metadata.get("author") or ""), 160) or None

    email_headers_lines = []
    if file_type == "eml":
        for hdr_key, hdr_label in (
            ("from", "From"),
            ("reply_to", "Reply-To"),
            ("return_path", "Return-Path"),
            ("authentication_results", "Authentication-Results"),
            ("received_spf", "Received-SPF"),
        ):
            val = sanitize_untrusted_text(str(document_metadata.get(hdr_key) or ""), 600)
            if val:
                email_headers_lines.append(f"{hdr_label}: {val}")
    email_headers_text = "\n".join(email_headers_lines)

    default_label = (
        f"Offer Letter — {company_clean}"
        if company_clean
        else (f"Offer Letter OCR — {safe_filename}" if file_type == "image" else f"Offer Letter — {safe_filename}")
    )
    display_title = (title_raw or doc_subject or default_label)[:240]

    contact_fields = [
        c for c in (recruiter_clean, sender_email, reply_to_email, return_path, doc_author) if c
    ]
    urls_block = "\n".join(safe_urls)
    notes_clean = _redact_urls_in_text(notes_raw, redact_query_params=redact_query_params)

    combined = "\n".join(
        part
        for part in (
            title_raw,
            company_clean,
            comp_clean,
            recruiter_clean,
            doc_subject,
            email_headers_text,
            clean_text,
            urls_block,
            notes_clean,
        )
        if part
    )

    base_report = _run_common_rules(
        module=AnalysisModule.OFFER_LETTER,
        title=display_title,
        combined_text=combined,
        contact_fields=contact_fields,
        email_headers_text=email_headers_text,
        sender_email=sender_email or recruiter_clean,
        reply_to_email=reply_to_email,
        url_targets=extracted_urls,
        redact_query_params=redact_query_params,
    )

    signals = extract_offer_letter_signals(
        extracted_text=clean_text,
        document_metadata=document_metadata,
        claimed_company=company_clean,
        recruiter_email=recruiter_clean,
        offered_compensation=comp_clean,
    )

    flags = list(base_report.red_flags)
    reasons = [
        r for r in base_report.reasons
        if not r.startswith("No deterministic fraud red flags matched")
    ]
    recommendations = list(base_report.recommendations)
    trust_indicators = [
        t for t in base_report.trust_indicators
        if not t.startswith("No rule-based advance-fee")
    ]
    extra_evidence = [
        ev for ev in base_report.evidence if ev.source != "External Verification (Pending Phase 6)"
    ]
    pending_ex = [
        ev for ev in base_report.evidence if ev.source == "External Verification (Pending Phase 6)"
    ]
    score = base_report.deterministic_risk_score

    def _add_offer_flag(
        code: str,
        flag_title: str,
        severity: str,
        weight: int,
        explanation: str,
        recommendation: str,
        excerpt: str | None = None,
    ) -> None:
        nonlocal score
        if any(f.code == code for f in flags):
            return
        score += weight
        flags.append(
            FlagItem(
                code=code,
                title=flag_title,
                severity=severity,
                explanation=explanation,
                evidence_excerpt=excerpt,
            )
        )
        reasons.append(f"[{code}] {flag_title}: {explanation}")
        if recommendation not in recommendations:
            recommendations.append(recommendation)
        extra_evidence.append(
            EvidenceItem(
                exhibit_code="EXH-TMP",
                source="Offer-Letter Rules (Phase 6 Step 4C)",
                summary=flag_title,
                excerpt=excerpt,
            )
        )

    # Integrity 1: Conflicting recruiter/company email domains across the letter & contact fields
    corp_domains: list[str] = signals["corporate_domains"]
    free_domains: list[str] = signals["free_webmail_domains"]
    if len(corp_domains) >= 2:
        _add_offer_flag(
            "OFR-ID-01",
            "Conflicting Corporate Domains in Offer Letter",
            "high",
            26,
            f"Offer references multiple distinct corporate email domains ({corp_domains[0]} vs {corp_domains[1]}), indicating potential domain spoofing.",
            "Verify with the employer's official HR domain why multiple unrelated domains appear in the appointment letter.",
            excerpt=" vs ".join(corp_domains[:2]),
        )
    elif company_clean and free_domains and not corp_domains:
        _add_offer_flag(
            "OFR-ID-01",
            "Named Company Impersonated via Consumer Webmail Only",
            "medium",
            16,
            f"Claims to represent '{company_clean}' while providing only consumer webmail ({free_domains[0]}).",
            "Contact the named organization directly via its verified corporate domain to confirm recruiter identity.",
            excerpt=f"{company_clean} / {free_domains[0]}",
        )

    # Integrity 2: Conflicting salary figures or conflicting work/company terms
    salaries: list[float] = signals["annualized_salaries"]
    contradiction_notes: list[str] = []
    if len(salaries) >= 2:
        lo_sal, hi_sal = min(salaries), max(salaries)
        if lo_sal > 0 and (hi_sal / lo_sal) >= 1.8:
            contradiction_notes.append(
                f"conflicting annualized salary values (~${lo_sal:,.0f} vs ~${hi_sal:,.0f})"
            )

    org_mentions: list[str] = signals["org_header_mentions"]
    if company_clean and org_mentions:
        cl_norm = company_clean.lower()
        if not any(cl_norm in org.lower() or org.lower() in cl_norm for org in org_mentions):
            contradiction_notes.append(
                f"claimed company ('{company_clean}') differs from letter organization header ('{org_mentions[0]}')"
            )

    lower_body = clean_text.lower()
    if (
        "full-time" in lower_body
        and "part-time" in lower_body
        and "unpaid training" in lower_body
    ) or (
        "100% remote" in lower_body
        and "mandatory daily in-person" in lower_body
    ):
        contradiction_notes.append("conflicting employment status or work-location clauses")

    if contradiction_notes:
        detail_msg = "; ".join(contradiction_notes)
        _add_offer_flag(
            "OFR-INT-01",
            "Internal Contradictions in Offer Terms",
            "medium",
            22,
            f"Offer text contains internal inconsistencies: {detail_msg}.",
            "Ask HR in writing to clarify mismatched salary, company-name, or employment-mode terms before signing.",
            excerpt=sanitize_untrusted_text(detail_msg, 300),
        )

    # Integrity 3: Missing structural details (low weight so missing info NEVER forces fake/suspicious alone)
    missing_elems: list[str] = signals["missing_elements"]
    if len(missing_elems) >= 2:
        _add_offer_flag(
            "OFR-INT-02",
            "Standard Appointment Details Missing or Vague",
            "low",
            12,
            (
                f"Offer text omits {', '.join(missing_elems)}. Missing information alone does not prove fraud, "
                "because authentic offers vary in format, so verify missing specifics directly with HR."
            ),
            "Request written clarification of role title, compensation breakdown, joining date, and official company contact details.",
            excerpt=", ".join(missing_elems),
        )
    elif len(missing_elems) == 0:
        trust_indicators.append(
            "Includes structured offer-letter fields (position, compensation, start timing, and company contact; authenticity still requires independent verification)."
        )

    if not flags:
        trust_indicators.append(
            "No rule-based advance-fee, banking-PIN, coercion, or contradiction triggers matched in extracted offer text."
        )
        reasons.append(
            "No deterministic offer-letter red flags matched, though authentic company identity still requires external verification."
        )
        recommendations.append(
            "Verify the offer independently via the company's official careers portal or corporate HR directory before returning signed forms."
        )

    score = max(0, min(100, score))
    if any(f.severity == "critical" for f in flags):
        score = max(score, 72)

    verdict, verdict_key = _score_to_verdict(score)

    doc_excerpt_parts = [f"status={extraction_status}"]
    if page_count is not None:
        doc_excerpt_parts.append(f"pages={page_count}")
    if document_metadata.get("ocr_used"):
        ocr_eng = sanitize_untrusted_text(str(document_metadata.get("ocr_engine") or "local"), 40)
        doc_excerpt_parts.append(f"ocr_used=True ({ocr_eng})")
    doc_excerpt_parts.append(f"urls_found={len(extracted_urls)}")
    if warnings:
        doc_excerpt_parts.append(f"warnings={'; '.join(warnings[:2])}")

    doc_exhibit = EvidenceItem(
        exhibit_code="EXH-01",
        source="Document Parser (Phase 6)",
        summary=f"Extracted untrusted {file_type.upper()} offer letter '{safe_filename}'.",
        excerpt=sanitize_untrusted_text(" | ".join(doc_excerpt_parts), max_length=900),
    )

    reordered = [doc_exhibit, *extra_evidence, *pending_ex]
    re_numbered = [
        ev.model_copy(update={"exhibit_code": f"EXH-{idx:02d}"})
        for idx, ev in enumerate(reordered, start=1)
    ]

    final_report = base_report.model_copy(
        update={
            "deterministic_risk_score": score,
            "risk_score": score,
            "verdict": verdict,
            "verdict_key": verdict_key,
            "reasons": reasons,
            "red_flags": flags,
            "trust_indicators": trust_indicators,
            "evidence": re_numbered,
            "recommendations": recommendations,
            "recommended_precautions": recommendations,
        }
    )
    if redact_query_params:
        final_report = sanitize_report_urls(final_report)
    return final_report, signals
