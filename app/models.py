"""Database models for NetPilot Ops Center."""
from datetime import datetime

from sqlalchemy import (Boolean, Column, DateTime, Float, ForeignKey,
                        Integer, String, Text)

from app.database import Base


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    email = Column(String(255), unique=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)


class Target(Base):
    """A real host/URL the prober measures (ping / TCP / DNS / HTTP)."""
    __tablename__ = "targets"
    id = Column(Integer, primary_key=True)
    name = Column(String(255), nullable=False)
    host = Column(String(255), nullable=False)  # IP or hostname or URL
    kind = Column(String(32), default="ping")   # ping | tcp | dns | http | traceroute
    port = Column(Integer, nullable=True)
    interval_s = Column(Integer, default=30)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class Sample(Base):
    """One probe measurement for a target."""
    __tablename__ = "samples"
    id = Column(Integer, primary_key=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=False)
    ts = Column(DateTime, default=datetime.utcnow, nullable=False)
    ok = Column(Boolean, default=True)
    rtt_ms = Column(Float, nullable=True)
    loss_pct = Column(Float, nullable=True)
    detail = Column(Text, nullable=True)  # JSON blob: status, hops, tls, ...


class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True)
    rule = Column(String(128), nullable=False)       # e.g. latency_high
    severity = Column(String(32), default="warning")  # info | warning | critical
    message = Column(Text, nullable=False)
    source = Column(String(255), nullable=True)      # target name / link id / prefix
    status = Column(String(32), default="active")    # active | acknowledged | resolved
    created_at = Column(DateTime, default=datetime.utcnow)
    resolved_at = Column(DateTime, nullable=True)


class Incident(Base):
    """Timeline entries: link toggles, BGP flaps, change runs, etc."""
    __tablename__ = "incidents"
    id = Column(Integer, primary_key=True)
    kind = Column(String(64), nullable=False)
    title = Column(String(255), nullable=False)
    detail = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)


class ChangeReport(Base):
    __tablename__ = "change_reports"
    id = Column(Integer, primary_key=True)
    change_type = Column(String(64), nullable=False)
    params = Column(Text, nullable=False)   # JSON
    verdict = Column(String(16), nullable=False)  # PASS | FAIL
    report = Column(Text, nullable=False)   # JSON: pre-checks, post-checks, rib diff
    created_at = Column(DateTime, default=datetime.utcnow)


class Lab(Base):
    """A lab created via NetPilot — recorded here, never invented."""
    __tablename__ = "labs"
    id = Column(Integer, primary_key=True)
    name = Column(String(255), nullable=False)
    vendor = Column(String(64), nullable=True)
    status = Column(String(64), default="unknown")
    ssh_endpoint = Column(String(255), nullable=True)
    netpilot_ref = Column(String(255), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
