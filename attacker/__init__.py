"""
AISecLab ThreatSim: Autonomous Offensive Agent

This package implements the red-team agent loop:
Planner → Executor → Analyzer → Update.

All public interfaces are async to support concurrent LLM calls and
non-blocking subprocess execution.
"""
