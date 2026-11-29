#!/bin/bash
cd "$(dirname "$0")"
echo "Setting up Cyber Saathi backend..."
echo
if [ ! -d "venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
fi
source venv/bin/activate
echo "Installing requirements..."
pip install -r requirements.txt
if [ ! -f ".env" ]; then
    cp .env.example .env
    echo
    echo "IMPORTANT: Opening .env in TextEdit. Paste your Gemini key after GEMINI_API_KEY="
    echo "Save the file and close it to continue."
    open -e .env
    read -p "Press Enter once you've saved and closed the .env file..."
fi
echo
echo "Starting server at http://localhost:8000"
echo "In the app: Settings -> Backend & API -> http://<this-computer-IP>:8000"
echo "Press CTRL+C to stop the server."
echo
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
