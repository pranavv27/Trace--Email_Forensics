"""Explainable AI/ML email threat classification and risk scoring engine."""

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import joblib

from app.config import get_settings
from app.parsing.email_parser import ParsedEmail

logger = logging.getLogger("sentinelmail.ml")

URGENCY_PATTERNS = [
    r"\burgent\b",
    r"\bimmediately\b",
    r"\bwithin 24 hours\b",
    r"\baccount (has been )?(suspended|locked|limited|closed)\b",
    r"\bverify your (account|identity|password|billing)\b",
    r"\baction required\b",
    r"\bunauthorized (login|access|activity)\b",
    r"\bwire transfer\b",
    r"\bgift cards?\b",
]

SUSPICIOUS_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".loan", ".work"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "rb.gy"}

CATEGORY_BASE_WEIGHT = {
    "Safe": 5.0,
    "Spam": 35.0,
    "Suspicious": 55.0,
    "Phishing": 75.0,
    "Malicious": 85.0,
}


@dataclass
class IndicatorItem:
    indicator_type: str
    severity: str  # low, medium, high, critical
    weight: float
    title: str
    description: str
    evidence_value: Optional[str] = None


@dataclass
class ClassificationOutput:
    category: str
    risk_score: float
    model_confidence: Optional[float]
    uncertainty_note: Optional[str]
    model_used: str
    explanation_summary: str
    score_breakdown: Dict[str, float]
    indicators: List[IndicatorItem] = field(default_factory=list)


class ThreatClassifier:
    def __init__(self):
        self._pipeline = None
        self._model_loaded = False
        self._load_model()

    def _load_model(self):
        settings = get_settings()
        model_path = Path(settings.ML_MODEL_DIR) / "sklearn_phishing_pipeline.joblib"
        if model_path.exists():
            try:
                self._pipeline = joblib.load(model_path)
                self._model_loaded = True
                logger.info("Loaded trained sklearn pipeline from %s", model_path)
            except Exception as exc:
                logger.warning("Failed to load sklearn model: %s", exc)
                self._pipeline = None
                self._model_loaded = False

    def reload(self):
        self._load_model()

    def classify(self, parsed: ParsedEmail, url_risk_bonus: float = 0.0) -> ClassificationOutput:
        indicators: List[IndicatorItem] = []
        breakdown: Dict[str, float] = {
            "ml_text_signal": 0.0,
            "authentication_signal": 0.0,
            "sender_domain_signal": 0.0,
            "linguistic_urgency_signal": 0.0,
            "url_signal": 0.0,
            "attachment_signal": 0.0,
        }

        combined_text = f"{parsed.subject}\n{parsed.body_text}".strip()

        # 1. ML Text Classification (TF-IDF + LogisticRegression)
        ml_label = "Safe"
        ml_confidence: Optional[float] = None
        model_used = "Heuristic-Only (ML model not trained yet)"
        uncertainty_note: Optional[str] = None

        if self._model_loaded and self._pipeline is not None and combined_text:
            model_used = "TF-IDF + LogisticRegression"
            probs = self._pipeline.predict_proba([combined_text])[0]
            classes = list(self._pipeline.classes_)
            best_idx = int(probs.argmax())
            ml_label = str(classes[best_idx])
            ml_confidence = round(float(probs[best_idx]), 4)

            base_w = CATEGORY_BASE_WEIGHT.get(ml_label, 25.0)
            # Scale contribution by confidence, capped at 35 points so headers/URLs/attachments also matter
            ml_contrib = round((base_w / 100.0) * ml_confidence * 35.0, 2)
            breakdown["ml_text_signal"] = ml_contrib

            if ml_confidence < 0.60:
                uncertainty_note = (
                    f"Low ML model confidence ({ml_confidence:.0%}). "
                    "Classification relies heavily on header, URL, and structural indicators."
                )

            if ml_label != "Safe":
                indicators.append(
                    IndicatorItem(
                        indicator_type="ml_classification",
                        severity="high" if ml_label in ("Phishing", "Malicious") else "medium",
                        weight=ml_contrib,
                        title=f"ML Classifier predicted '{ml_label}'",
                        description=(
                            f"TF-IDF + LogisticRegression classified email text as {ml_label} "
                            f"with {ml_confidence:.1%} model confidence."
                        ),
                        evidence_value=f"{ml_label} ({ml_confidence:.2f})",
                    )
                )
        else:
            uncertainty_note = (
                "Trained ML model artifact not found; risk score is computed from deterministic "
                "authentication, domain, linguistic, URL, and attachment signals."
            )

        # 2. Email Authentication Signals (SPF / DKIM / DMARC)
        auth_score = 0.0
        for proto, res in (
            ("SPF", parsed.spf_result),
            ("DKIM", parsed.dkim_result),
            ("DMARC", parsed.dmarc_result),
        ):
            if res in ("fail", "hardfail"):
                auth_score += 10.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="auth_failure",
                        severity="high",
                        weight=10.0,
                        title=f"{proto} authentication failed",
                        description=f"Email failed {proto} verification ({res}), indicating potential sender spoofing.",
                        evidence_value=f"{proto}={res}",
                    )
                )
            elif res in ("softfail", "temperror", "permerror"):
                auth_score += 5.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="auth_warning",
                        severity="medium",
                        weight=5.0,
                        title=f"{proto} returned {res}",
                        description=f"{proto} check did not cleanly pass ({res}).",
                        evidence_value=f"{proto}={res}",
                    )
                )
        breakdown["authentication_signal"] = min(auth_score, 30.0)

        # 3. Sender-Domain Anomaly Detection
        domain_score = 0.0
        sender_dom = (parsed.sender_domain or "").lower()
        if parsed.reply_to and "@" in parsed.reply_to:
            reply_dom = parsed.reply_to.split("@", 1)[1].lower().strip(">")
            if sender_dom and reply_dom != sender_dom:
                domain_score += 12.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="domain_anomaly",
                        severity="high",
                        weight=12.0,
                        title="Reply-To domain mismatch",
                        description=f"Sender domain ({sender_dom}) differs from Reply-To domain ({reply_dom}).",
                        evidence_value=f"From={sender_dom}, Reply-To={reply_dom}",
                    )
                )

        if parsed.return_path and "@" in parsed.return_path:
            rp_dom = parsed.return_path.split("@", 1)[1].lower().strip(">")
            if sender_dom and rp_dom != sender_dom:
                domain_score += 8.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="domain_anomaly",
                        severity="medium",
                        weight=8.0,
                        title="Return-Path domain mismatch",
                        description=f"Sender domain ({sender_dom}) differs from Return-Path ({rp_dom}).",
                        evidence_value=f"From={sender_dom}, Return-Path={rp_dom}",
                    )
                )

        if sender_dom and any(sender_dom.endswith(tld) for tld in SUSPICIOUS_TLDS):
            domain_score += 8.0
            indicators.append(
                IndicatorItem(
                    indicator_type="suspicious_tld",
                    severity="medium",
                    weight=8.0,
                    title="High-risk sender TLD",
                    description=f"Sender domain '{sender_dom}' uses a TLD frequently associated with disposable phishing domains.",
                    evidence_value=sender_dom,
                )
            )
        breakdown["sender_domain_signal"] = min(domain_score, 25.0)

        # 4. Urgency & Social-Engineering Detection
        urgency_hits = []
        for pat in URGENCY_PATTERNS:
            m = re.search(pat, combined_text, re.I)
            if m:
                urgency_hits.append(m.group(0))
        if urgency_hits:
            u_score = min(len(urgency_hits) * 6.0, 18.0)
            breakdown["linguistic_urgency_signal"] = u_score
            indicators.append(
                IndicatorItem(
                    indicator_type="urgency_social_engineering",
                    severity="high" if len(urgency_hits) >= 2 else "medium",
                    weight=u_score,
                    title="Urgency / social-engineering language detected",
                    description="Email contains high-pressure or credential-solicitation phrasing.",
                    evidence_value=", ".join(urgency_hits[:5]),
                )
            )

        # 5. URL Risk Indicators
        url_score = 0.0
        for u in parsed.urls:
            p = urlparse(u)
            host = (p.hostname or "").lower()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", host):
                url_score += 12.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="url_risk",
                        severity="high",
                        weight=12.0,
                        title="IP-literal URL detected",
                        description="URL points directly to an IP address instead of a registered domain.",
                        evidence_value=u,
                    )
                )
            elif host in URL_SHORTENERS:
                url_score += 8.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="url_risk",
                        severity="medium",
                        weight=8.0,
                        title="URL shortener used",
                        description=f"Email uses URL shortener ({host}) which obscures final destination.",
                        evidence_value=u,
                    )
                )
            elif "xn--" in host:
                url_score += 12.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="url_risk",
                        severity="high",
                        weight=12.0,
                        title="Punycode / IDN homograph domain",
                        description="URL domain uses punycode (xn--), often used in lookalike attacks.",
                        evidence_value=u,
                    )
                )
            elif p.scheme == "http" and any(k in u.lower() for k in ("login", "verify", "password", "signin", "bank")):
                url_score += 10.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="url_risk",
                        severity="high",
                        weight=10.0,
                        title="Unencrypted HTTP credential link",
                        description="Email links to a credential/login path over unencrypted HTTP.",
                        evidence_value=u,
                    )
                )

        url_score = min(url_score + url_risk_bonus, 25.0)
        breakdown["url_signal"] = url_score

        # 6. Dangerous Attachment Indicators
        att_score = 0.0
        for att in parsed.attachments:
            if att.is_executable_or_macro:
                att_score += 20.0
                indicators.append(
                    IndicatorItem(
                        indicator_type="dangerous_attachment",
                        severity="critical",
                        weight=20.0,
                        title="Executable or macro-enabled attachment",
                        description=f"Attachment '{att.filename}' ({att.content_type}) has a high-risk extension.",
                        evidence_value=f"{att.filename} (SHA256: {att.sha256[:16]}...)",
                    )
                )
        breakdown["attachment_signal"] = min(att_score, 25.0)

        # Total risk score (0-100)
        raw_total = sum(breakdown.values())
        risk_score = round(min(max(raw_total, 0.0), 100.0), 1)

        # Determine final category from combined evidence (never label arbitrary emails malicious)
        if breakdown["attachment_signal"] >= 20.0 and risk_score >= 45.0:
            final_category = "Malicious"
        elif risk_score >= 60.0 or (ml_label == "Phishing" and risk_score >= 45.0):
            final_category = "Phishing"
        elif ml_label == "Spam" and risk_score >= 25.0 and breakdown["authentication_signal"] == 0:
            final_category = "Spam"
        elif risk_score >= 25.0:
            final_category = "Suspicious"
        else:
            final_category = "Safe"

        if not indicators:
            summary = "No significant threat indicators detected; authentication and content signals appear normal."
        else:
            top_titles = "; ".join(i.title for i in indicators[:3])
            summary = f"Classified as {final_category} (risk {risk_score}/100). Key signals: {top_titles}."

        return ClassificationOutput(
            category=final_category,
            risk_score=risk_score,
            model_confidence=ml_confidence,
            uncertainty_note=uncertainty_note,
            model_used=model_used,
            explanation_summary=summary,
            score_breakdown=breakdown,
            indicators=indicators,
        )


_classifier_singleton: Optional[ThreatClassifier] = None


def get_classifier() -> ThreatClassifier:
    global _classifier_singleton
    if _classifier_singleton is None:
        _classifier_singleton = ThreatClassifier()
    return _classifier_singleton
