"""Windows Security log collector. Run from an Administrator terminal on Windows.

NOTE: this file needs pywin32 and a real Windows machine; the parsing logic it
relies on (parser.py) is unit-tested separately.
"""
import sys, time, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "backend"))

import win32evtlog  # type: ignore  # pip install pywin32

from app import db, pipeline
from collector.parser import parse_event_xml

WATCHED_IDS = [4624, 4625, 4720, 4726, 4740, 1102]
POLL_SECONDS = 10
FIRST_RUN_LOOKBACK_MS = 24 * 3600 * 1000     # on first start, read the last 24 hours


def build_query(last_record: int) -> str:
    ids = " or ".join(f"EventID={i}" for i in WATCHED_IDS)
    if last_record:
        return f"*[System[({ids}) and EventRecordID>{last_record}]]"
    return f"*[System[({ids}) and TimeCreated[timediff(@SystemTime) <= {FIRST_RUN_LOOKBACK_MS}]]]"


def read_new_events(last_record: int):
    handle = win32evtlog.EvtQuery(
        "Security",
        win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
        build_query(last_record), None,
    )
    events = []
    while True:
        batch = win32evtlog.EvtNext(handle, 100)
        if not batch:
            break
        for raw in batch:
            xml = win32evtlog.EvtRender(raw, win32evtlog.EvtRenderEventXml)
            events.append(parse_event_xml(xml))
    return events


def main(db_path: str = "sentinel.db"):
    conn = db.connect(db_path)
    print("Sentinel collector started (Ctrl+C to stop)")
    while True:
        try:
            last = int(db.get_state(conn, "last_record", "0"))
            events = read_new_events(last)
            if events:
                ids = pipeline.ingest(conn, events)
                db.set_state(conn, "last_record", str(max(e.record_number for e in events)))
                print(f"ingested {len(events)} events -> {len(set(ids))} incident(s)")
        except KeyboardInterrupt:
            print("stopped")
            break
        except Exception as exc:               # keep running; log and retry
            print(f"collector error: {exc}")
        time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
