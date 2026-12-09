"""Parse Windows event XML into normalized Events. No win32 import, so it is testable anywhere."""
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "backend"))
from app.models import Event  # noqa: E402

NS = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}


def _parse_time(value: str) -> datetime:
    # Windows gives 7 fractional digits ("...123456700Z"); Python wants at most 6.
    value = re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00"))
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def _clean(v):
    return None if v in (None, "", "-") else v


def parse_event_xml(xml_text: str) -> Event:
    root = ET.fromstring(xml_text)
    system = root.find("e:System", NS)
    event_id = int(system.find("e:EventID", NS).text)
    data = {d.get("Name"): (d.text or "") for d in root.findall("e:EventData/e:Data", NS)}

    # Which field names carry "the account this is about" differs per event type.
    if event_id == 1102:
        user = data.get("SubjectUserName")
    else:
        user = data.get("TargetUserName") or data.get("SubjectUserName")

    logon_type = data.get("LogonType")
    return Event(
        record_number=int(system.find("e:EventRecordID", NS).text),
        event_id=event_id,
        time_created=_parse_time(system.find("e:TimeCreated", NS).get("SystemTime")),
        user=_clean(user),
        source_ip=_clean(data.get("IpAddress")),
        logon_type=int(logon_type) if logon_type and logon_type.isdigit() else None,
        workstation=_clean(data.get("WorkstationName")),
        host=_clean(system.find("e:Computer", NS).text),
        raw=data,
    )
