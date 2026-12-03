"""Alerting engine for NetPilot Ops Center.

REAL evaluations of REAL measurements — honesty notice
-------------------------------------------------------
Unlike the simulated traffic flows in ``app.flows``, alerts here are
never invented: an alert is created only when a real probe sample, a
real link-state change, or a real BGP flap event actually happened and
matched a rule in ``RULES``. Thresholds are evaluated against the
measurement values passed in; no alert is raised for anything that
did not actually occur. Deduplication (10 minutes per rule+source)
prevents alert storms for one ongoing condition, it never suppresses
a genuinely new condition.
"""

from datetime import datetime, timedelta

from app.models import Alert, Incident

RULES = {
    "latency_high": {"threshold_ms": 200, "severity": "warning"},
    "loss_high": {"threshold_pct": 10, "severity": "warning"},
    "target_down": {"severity": "critical"},
    "link_down": {"severity": "critical"},
    "bgp_flap": {"severity": "warning"},
}

DEDUP_WINDOW = timedelta(minutes=10)


def get_rules():
    """Return the alert rule definitions."""
    return RULES


def _active_alert(db, rule, source):
    """Return the existing active Alert for rule+source, or None."""
    return (
        db.query(Alert)
        .filter(Alert.rule == rule, Alert.source == source, Alert.status == "active")
        .order_by(Alert.created_at.desc())
        .first()
    )


def _create_alert(db, rule, severity, message, source):
    """Create an Alert, unless an active one for rule+source exists.

    Dedup: if an active alert with the same rule+source was created
    within the last 10 minutes, return that existing alert instead of
    creating a duplicate.
    """
    cutoff = datetime.utcnow() - DEDUP_WINDOW
    existing = (
        db.query(Alert)
        .filter(
            Alert.rule == rule,
            Alert.source == source,
            Alert.status == "active",
            Alert.created_at >= cutoff,
        )
        .order_by(Alert.created_at.desc())
        .first()
    )
    if existing is not None:
        return existing
    alert = Alert(
        rule=rule,
        severity=severity,
        message=message,
        source=source,
        status="active",
        created_at=datetime.utcnow(),
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    return alert


def evaluate_sample(db, target, sample):
    """Evaluate one real probe sample against the alert rules.

    ``sample`` is a dict like ``{"ok": bool, "rtt_ms": float|None,
    "loss_pct": float|None}``. Returns the list of Alerts newly
    created (possibly empty). Only real measured breaches raise alerts.
    """
    created = []
    source = target.name

    if not sample.get("ok", False):
        if _active_alert(db, "target_down", source) is None:
            created.append(_create_alert(
                db, "target_down", RULES["target_down"]["severity"],
                f"{target.name} is down", source))
        db.commit()
        return created

    rtt = sample.get("rtt_ms")
    if rtt is not None and rtt > RULES["latency_high"]["threshold_ms"]:
        if _active_alert(db, "latency_high", source) is None:
            created.append(_create_alert(
                db, "latency_high", RULES["latency_high"]["severity"],
                f"{target.name} latency high: {rtt} ms "
                f"(threshold {RULES['latency_high']['threshold_ms']} ms)",
                source))

    loss = sample.get("loss_pct")
    if loss is not None and loss > RULES["loss_high"]["threshold_pct"]:
        if _active_alert(db, "loss_high", source) is None:
            created.append(_create_alert(
                db, "loss_high", RULES["loss_high"]["severity"],
                f"{target.name} packet loss high: {loss}% "
                f"(threshold {RULES['loss_high']['threshold_pct']}%)",
                source))

    db.commit()
    return created


def check_link_state(db, link_id, up):
    """Record a real link up/down transition.

    Link down: creates a critical ``link_down`` alert
    ("Link {link_id} is down", source=link_id) plus an Incident row
    (kind="link_down"). Link up: resolves any active ``link_down``
    alert for that link and logs an Incident (kind="link_up").
    Returns the Alert, or None if the link came up with no alert open.
    """
    if not up:
        existing = _active_alert(db, "link_down", link_id)
        if existing is not None:
            return existing
        alert = _create_alert(
            db, "link_down", RULES["link_down"]["severity"],
            f"Link {link_id} is down", link_id)
        db.add(Incident(kind="link_down", title=f"Link {link_id} is down"))
        db.commit()
        return alert

    alert = _active_alert(db, "link_down", link_id)
    if alert is None:
        return None
    alert.status = "resolved"
    alert.resolved_at = datetime.utcnow()
    db.add(Incident(kind="link_up", title=f"Link {link_id} is up"))
    db.commit()
    db.refresh(alert)
    return alert


def report_bgp_flap(db, router_id, neighbor):
    """Record a real BGP session flap: warning alert + Incident row."""
    message = f"BGP session {router_id} <-> {neighbor} flapped"
    source = f"{router_id}:{neighbor}"
    alert = _create_alert(
        db, "bgp_flap", RULES["bgp_flap"]["severity"], message, source)
    db.add(Incident(kind="bgp_flap", title=message))
    db.commit()
    db.refresh(alert)
    return alert


def ack_alert(db, alert_id):
    """Acknowledge an active alert. Returns the Alert or None."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        return None
    if alert.status == "active":
        alert.status = "acknowledged"
        db.commit()
        db.refresh(alert)
    return alert


def resolve_alert(db, alert_id):
    """Resolve an alert. Returns the Alert or None."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if alert is None:
        return None
    if alert.status != "resolved":
        alert.status = "resolved"
        alert.resolved_at = datetime.utcnow()
        db.commit()
        db.refresh(alert)
    return alert


def list_alerts(db, status=None):
    """All alerts, newest first; optionally filtered by status."""
    q = db.query(Alert)
    if status is not None:
        q = q.filter(Alert.status == status)
    return q.order_by(Alert.created_at.desc(), Alert.id.desc()).all()
