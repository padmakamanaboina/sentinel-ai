"""Run the AI agent on pending incidents.

  python -m backend.app.analyze            # analyze once
  python -m backend.app.analyze --watch    # keep analyzing new incidents
Set SENTINEL_MODEL to use another Ollama model (default llama3.2:3b).
"""
import os
import sys
import time

from . import db
from .agent.analyzer import analyze_incident, pending_ids
from .agent.llm import OllamaClient


def main(llm=None, path: str = "sentinel.db"):
    llm = llm or OllamaClient()
    if not llm.available():
        sys.exit("Ollama is not reachable at http://localhost:11434. Start it with: ollama serve")
    conn = db.connect(path)
    total = conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
    print(f"Database: {os.path.abspath(path)} ({total} incidents) | model: {llm.name}")
    if total == 0:
        print("No incidents in this database. Open the dashboard and click 'Simulate attack' "
              "(or run the collector), then run this again from the same folder.")
    watch = "--watch" in sys.argv
    while True:
        ids = pending_ids(conn)
        if not ids and not watch and total:
            print("Nothing to analyze: every incident is already analyzed (or failed 3 times).")
        for i in ids:
            print(f"analyzing incident {i} (a small model on CPU can take up to a minute)...", flush=True)
            r = analyze_incident(conn, i, llm)
            print("  done: severity=%s" % r["severity"] if r["ok"] else f"  FAILED: {r['error']}")
        if not watch:
            break
        time.sleep(15)


if __name__ == "__main__":
    main()
