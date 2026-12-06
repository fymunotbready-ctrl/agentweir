#!/usr/bin/env bash
# Smoke test: bring up the compose stack, push a demo log, fetch the session,
# verify the chain linkage. Requires docker + curl + python3.
set -euo pipefail

cd "$(dirname "$0")/.."

if ! command -v docker >/dev/null 2>&1; then
  echo "SKIP: docker not available in this environment" >&2
  exit 0
fi

docker compose -f cloud/docker-compose.yml up -d --build
trap 'docker compose -f cloud/docker-compose.yml down -v' EXIT

# wait for API
for i in $(seq 1 60); do
  if curl -fsS http://localhost:8000/health >/dev/null 2>&1; then break; fi
  sleep 2
done
curl -fsS http://localhost:8000/health

# register a throwaway user
EMAIL="smoke-$(date +%s)@test.com"
TOKEN=$(curl -fsS -X POST http://localhost:8000/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"password123\"}" | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')

# build a tiny valid log
python3 - <<'PY'
import hashlib, json
fields = '{"v":2,"seq":1,"type":"net.connect","decision":"allow","host":"example.com","port":443,'
digest = hashlib.sha256((fields[:-1] + "}").encode()).hexdigest()
print(fields + '"hash":"' + digest + '"}')
PY > /tmp/smoke.jsonl

# push it
RESP=$(curl -fsS -X POST http://localhost:8000/api/v1/sessions/upload \
  -H "Authorization: Bearer $TOKEN" \
  -F "file=@/tmp/smoke.jsonl" -F "name=smoke" -F "agent=test")
echo "$RESP"
SID=$(echo "$RESP" | python3 -c 'import sys,json;print(json.load(sys.stdin)["session_id"])')
assert [ -n "$SID" ]

# fetch session and check chain flag
curl -fsS "http://localhost:8000/api/v1/sessions/$SID" -H "Authorization: Bearer $TOKEN" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["hash_chain_valid"] is True; print("chain OK")'

echo "SMOKE OK"
EOF
chmod +x scripts/smoke_compose.sh
bash -n scripts/smoke_compose.sh && echo "syntax ok"
