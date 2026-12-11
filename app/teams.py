"""Livraison Teams via le trigger Workflows « When a Teams webhook request is received ».

Les Office 365 Connectors sont retires depuis mai 2026 : le webhook attendu est celui
du Workflows app, qui accepte une Adaptive Card dans une enveloppe {"type": "message"}.
"""
import httpx

from . import config


def build_payload(alerts, max_items=10):
    p0 = [a for a in alerts if a["priority"] == "P0"]
    shown = p0[:max_items]
    lines = []
    for alert in shown:
        score = "CVSS %.1f" % alert["cvss"] if alert.get("cvss") is not None else "CVSS n/a"
        epss = "EPSS %.4f" % alert["epss"] if alert.get("epss") is not None else "EPSS n/a"
        lines.append("[P0] %s · %s · %s\n%s\n%s" % (
            alert["id"], alert.get("technos") and ", ".join(alert["technos"]) or "-",
            score, epss, alert.get("title") or "; ".join(alert["reasons"])))
    extra = len(p0) - len(shown)
    if extra > 0:
        lines.append("(+ %s autre(s) P0)" % extra)
    body = [
        {"type": "TextBlock", "text": "Veille CVE : %s alerte(s) P0" % len(p0),
         "weight": "Bolder", "size": "Medium"},
        {"type": "TextBlock", "text": "\n\n".join(lines), "wrap": True},
    ]
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "type": "AdaptiveCard", "version": "1.4", "body": body}
    return {"type": "message",
            "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}


def push_alerts(webhook_url, alerts):
    """Envoie une carte. Leve une exception si Teams repond autre chose que 200/202."""
    payload = build_payload(alerts)
    resp = httpx.post(webhook_url, json=payload, timeout=30,
                      headers={"User-Agent": config.USER_AGENT})
    resp.raise_for_status()
    return 1
