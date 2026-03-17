#!/bin/bash
# CyberVeille Dashboard — development start script
set -e

cd "$(dirname "$0")/.."

source venv/bin/activate

echo "Starting CyberVeille API on http://127.0.0.1:8000 ..."
uvicorn dashboard.api.main:app --host 127.0.0.1 --port 8000 --workers 1 &
API_PID=$!

echo "Starting CyberVeille Dashboard on http://0.0.0.0:8501 ..."
streamlit run dashboard/streamlit/app.py \
    --server.port 8501 \
    --server.address 0.0.0.0 \
    --server.headless true &
DASH_PID=$!

echo ""
echo "Services running:"
echo "  API:       http://localhost:8000/docs"
echo "  Dashboard: http://localhost:8501"
echo ""
echo "Press Ctrl+C to stop."

trap "kill $API_PID $DASH_PID 2>/dev/null; exit" INT TERM
wait
