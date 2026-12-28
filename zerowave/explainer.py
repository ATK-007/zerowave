"""Alert explainer — Groq Llama-3.3 70B synthesis with deterministic fallback.

When ``GROQ_API_KEY`` is set, calls Groq ``llama-3.3-70b-versatile`` to
summarize why an alarm tripped, map it to MITRE ATT&CK, and recommend
containment.  Otherwise a clean, deterministic summary is returned — no
external dependency, no network call.
"""

from __future__ import annotations

from typing import Optional

from zerowave.config import get_settings
from zerowave.models import AlarmTier, RiskScore, SignalDetail, TelemetryEvent


# --------------------------------------------------------------------------- #
# MITRE ATT&CK mapping per signal (deterministic)
# --------------------------------------------------------------------------- #
_MITRE_MAP = {
    "edge_api_probing": "T1190 — Exploit Public-Facing Application / T1071 — Application Layer Protocol",
    "approval_reconciliation_bypass": "T1562 — Impair Defenses / T1078 — Valid Accounts (weak maker-checker)",
    "one_rupee_mule_burst": "T1204 — User Execution (micro-test) / T1020 — Automated Exfiltration (mule velocity)",
    "vendor_asn_bot_cluster": "T1190 / T1583 — Acquire Infrastructure (botnet ASN clustering)",
    "off_hours_privilege_drift": "T1078 — Valid Accounts / T1098 — Account Manipulation (off-hours privilege drift)",
}

_CONTAINMENT = {
    AlarmTier.GREEN: "Continue monitoring; no containment required.",
    AlarmTier.YELLOW: "Increase logging and watch the source IP/account for 30 minutes.",
    AlarmTier.ORANGE: "Rate-limit the source IP; stage account freeze and admin-role revocation for operator approval.",
    AlarmTier.RED: "Immediately rate-limit IP, freeze the implicated account, revoke admin roles (pending approval), and alert the SOC.",
}


def deterministic_explain(event: TelemetryEvent, risk: RiskScore) -> str:
    """Build a self-contained explanation without any LLM or network call."""
    lines: list[str] = []
    lines.append(f"ZeroWave alarm analysis for event {event.event_id}")
    lines.append(f"Tier: {risk.tier.value}  |  Confidence: {risk.confidence_score:.2f}")
    lines.append(f"Correlated signals: {risk.correlated_signal_count}")
    lines.append("")
    lines.append("Triggered signals:")
    if not risk.signals:
        lines.append("  - None significant")
    for s in risk.signals:
        if s.active:
            lines.append(f"  - [{s.name}] {s.reason} (strength {s.strength:.2f})")
    if not any(s.active for s in risk.signals):
        lines.append("  - No individual signal crossed the activation threshold; baseline noise.")
    lines.append("")
    lines.append("Reasons:")
    for r in risk.reasons:
        lines.append(f"  - {r}")
    if not risk.reasons:
        lines.append("  - None (below escalation threshold)")
    lines.append("")
    lines.append("MITRE ATT&CK mapping:")
    for s in risk.signals:
        if s.active and s.name in _MITRE_MAP:
            lines.append(f"  - {s.name}: {_MITRE_MAP[s.name]}")
    lines.append("")
    lines.append("Recommended containment: " + _CONTAINMENT.get(risk.tier, _CONTAINMENT[AlarmTier.GREEN]))
    lines.append("")
    lines.append("Note: deterministic fallback (GROQ_API_KEY not set).")
    return "\n".join(lines)


def _groq_explain(event: TelemetryEvent, risk: RiskScore) -> Optional[str]:
    """Attempt a Groq LLM explanation; return None on any failure."""
    api_key = get_settings().GROQ_API_KEY
    if not api_key:
        return None
    try:
        from groq import Groq

        client = Groq(api_key=api_key)
    except Exception:
        return None

    signal_summary = "; ".join(
        f"{s.name}={s.strength:.2f}" for s in risk.signals if s.active
    ) or "none active"

    prompt = (
        "You are a banking cybersecurity analyst. Summarize why this ZeroWave alarm tripped.\n"
        f"Event: {event.event_id} | endpoint={event.endpoint} | source_ip={event.source_ip} | "
        f"amount={event.amount} {event.currency} | off_hours={event.is_off_hours} | "
        f"admin_action={event.is_admin_action} | role_changed={event.role_changed} | "
        f"status={event.status_code} | failed_auth={event.failed_auth_count}\n"
        f"Tier: {risk.tier.value} | Confidence: {risk.confidence_score:.2f} | "
        f"Correlated signals: {risk.correlated_signal_count}\n"
        f"Active signals: {signal_summary}\n"
        "Tasks: (1) one-paragraph plain-language summary of why the alarm tripped, "
        "(2) map relevant activity to MITRE ATT&CK technique IDs, "
        "(3) recommend concrete containment steps. Keep it concise (<= 120 words). "
        "Do not invent facts beyond the fields provided."
    )
    try:
        resp = client.chat.completions.create(
            model="llama-3.3-70b-versatile",
            messages=[{"role": "user", "content": prompt}],
            temperature=0.2,
            max_tokens=250,
        )
        content = resp.choices[0].message.content
        if content:
            return content.strip()
    except Exception:
        return None
    return None


def explain(event: TelemetryEvent, risk: RiskScore) -> str:
    """Return an explanation for the alarm.

    Tries Groq first when configured; falls back to the deterministic summary.
    """
    llm_text = _groq_explain(event, risk)
    if llm_text:
        return llm_text
    return deterministic_explain(event, risk)
