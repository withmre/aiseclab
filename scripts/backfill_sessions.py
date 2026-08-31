#!/usr/bin/env python3
"""Backfill: import every .jsonl under logs/sessions/ into the database.

Usage:
    cd /path/to/AISecLab
    source .venv/bin/activate
    python scripts/backfill_sessions.py
"""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from project_paths import load_env

load_env()

from defensestack.ingester import load_all_sessions

sessions = load_all_sessions()
print(f"Imported {len(sessions)} sessions into DB")
