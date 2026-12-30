"""Writes events as CloudTrail writes them in its bucket. python3 tests/load.py <folder>, with one event per line in stdin."""
import gzip
import json
import pathlib
import sys
from collections import defaultdict

files = defaultdict(list)
for line in sys.stdin:
    e = json.loads(line)
    files[(e["recipientAccountId"], e["awsRegion"], e["eventTime"][:10])].append(e)
for (account, region, day), events in files.items():
    y, m, d = day.split("-")
    folder = pathlib.Path(sys.argv[1], "AWSLogs", account, "CloudTrail", region, y, m, d)
    folder.mkdir(parents=True, exist_ok=True)
    name = f"{account}_CloudTrail_{region}_{y}{m}{d}T0000Z_{abs(hash(day)) % 10**16:016d}.json.gz"
    (folder / name).write_bytes(gzip.compress(json.dumps({"Records": events}).encode()))
print(len(files), "files", sum(map(len, files.values())), "events")
