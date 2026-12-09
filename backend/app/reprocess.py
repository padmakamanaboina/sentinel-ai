"""Re-run detection over all stored events: python -m backend.app.reprocess"""
from . import db, pipeline

if __name__ == "__main__":
    conn = db.connect("sentinel.db")
    ids = pipeline.reprocess_all(conn)
    print(f"reprocessed -> {len(set(ids))} incident(s)")
