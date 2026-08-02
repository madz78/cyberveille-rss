#!/bin/bash
# CyberVeille Dashboard — development start script
set -e

cd "$(dirname "$0")/.."

source venv/bin/activate

API_PORT=$(python3 -c "import json; print(json.load(open('settings.json')).get('api_port', 8888))" 2>/dev/null || echo 8888)
DASH_PORT=$(python3 -c "import json; print(json.load(open('settings.json')).get('dashboard_port', 8501))" 2>/dev/null || echo 8501)

echo "Starting CyberVeille API on http://127.0.0.1:${API_PORT} ..."
uvicorn dashboard.api.main:app --host 127.0.0.1 --port "${API_PORT}" --workers 1 &
API_PID=$!

echo "Starting CyberVeille Dashboard on http://0.0.0.0:${DASH_PORT} ..."
streamlit run dashboard/streamlit/app.py \
    --server.port "${DASH_PORT}" \
    --server.address 0.0.0.0 \
    --server.headless true &
DASH_PID=$!

echo ""
echo "Services running:"
echo "  API:       http://localhost:${API_PORT}/docs"
echo "  Dashboard: http://localhost:${DASH_PORT}"
echo ""
echo "Press Ctrl+C to stop."

trap "kill $API_PID $DASH_PID 2>/dev/null; exit" INT TERM
wait
