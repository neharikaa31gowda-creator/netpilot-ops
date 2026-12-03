"""Background monitor for NetPilot Ops Center.

Repeatedly probes every enabled target, stores a Sample row per probe,
optionally hands the sample to the alerting module, and broadcasts the
result to any connected listeners (e.g. WebSocket clients).

The loop never crashes on a bad cycle: per-target and per-cycle errors
are logged and the loop carries on.
"""
import asyncio
import inspect
import json
import logging
from types import SimpleNamespace

from app.models import Sample, Target
from app.probing import probe_target

logger = logging.getLogger(__name__)

__all__ = ["monitor_loop", "run_once"]


async def _maybe_broadcast(broadcast, payload):
    """Call the broadcast hook, whether it is sync or async."""
    if broadcast is None:
        return
    try:
        result = broadcast(payload)
        if inspect.isawaitable(result):
            await result
    except Exception:
        logger.exception("broadcast failed for target %s",
                         payload.get("target_id"))


def _evaluate(db, target, sample_dict):
    """Hand a fresh sample to app.alerts.evaluate_sample if it exists.

    app.alerts.evaluate_sample(db, target, sample) takes the sample as
    a plain dict {"ok", "rtt_ms", "loss_pct"} -- NOT the ORM Sample row.
    The import happens here to avoid a circular import, and any failure
    is logged, never fatal: alerting must never break probing. The
    (db, sample) fallback covers an older evaluate_sample signature.
    """
    try:
        from app.alerts import evaluate_sample
    except Exception:
        return
    try:
        evaluate_sample(db, target, sample_dict)
    except TypeError:
        try:
            evaluate_sample(db, sample_dict)
        except Exception:
            logger.exception("evaluate_sample failed for target %s",
                             target.id)
    except Exception:
        logger.exception("evaluate_sample failed for target %s", target.id)


def _snapshot_targets(db):
    """Load enabled targets as plain objects (safe to use in a thread)."""
    rows = (db.query(Target)
            .filter(Target.enabled == True)  # noqa: E712 -- SQLAlchemy
            .order_by(Target.id)
            .all())
    return [SimpleNamespace(id=r.id, name=r.name, host=r.host,
                            kind=r.kind, port=r.port) for r in rows]


async def run_once(session_factory, broadcast=None):
    """Run a single probe cycle over all enabled targets.

    Returns the list of sample dicts created in this cycle.
    """
    samples = []
    db = session_factory()
    try:
        targets = _snapshot_targets(db)
        for target in targets:
            try:
                result = await asyncio.to_thread(probe_target, target)
            except Exception:
                logger.exception("probe failed for target %s (%s)",
                                 target.id, target.name)
                result = {"ok": False, "rtt_ms": None, "loss_pct": None,
                          "detail": {"ok": False,
                                     "error": "probe raised an exception"}}
            try:
                detail_json = json.dumps(result.get("detail") or {})
            except (TypeError, ValueError):
                detail_json = json.dumps(
                    {"ok": False, "error": "detail was not JSON-serialisable"})
            sample = Sample(target_id=target.id, ok=bool(result.get("ok")),
                            rtt_ms=result.get("rtt_ms"),
                            loss_pct=result.get("loss_pct"),
                            detail=detail_json)
            db.add(sample)
            db.commit()
            db.refresh(sample)
            sample_dict = {
                "id": sample.id,
                "target_id": sample.target_id,
                "ok": sample.ok,
                "rtt_ms": sample.rtt_ms,
                "loss_pct": sample.loss_pct,
                "detail": result.get("detail") or {},
                "ts": sample.ts.isoformat() if sample.ts else None,
            }
            _evaluate(db, target, sample_dict)
            samples.append(sample_dict)
            await _maybe_broadcast(broadcast, {
                "type": "sample",
                "target_id": target.id,
                "ok": sample.ok,
                "rtt_ms": sample.rtt_ms,
            })
    finally:
        db.close()
    return samples


async def monitor_loop(session_factory, broadcast, interval_s=30,
                       stop_event=None):
    """Probe forever until ``stop_event`` is set.

    Each cycle is one :func:`run_once` call; between cycles it sleeps
    ``interval_s`` seconds (waking early if ``stop_event`` is set).
    A failing cycle is logged, never fatal.
    """
    logger.info("monitor loop started (interval %ss)", interval_s)
    while True:
        if stop_event is not None and stop_event.is_set():
            break
        try:
            await run_once(session_factory, broadcast)
        except Exception:
            logger.exception("monitor cycle failed; continuing")
        if stop_event is not None:
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval_s)
            except asyncio.TimeoutError:
                pass
            if stop_event.is_set():
                break
        else:
            await asyncio.sleep(interval_s)
    logger.info("monitor loop stopped")
