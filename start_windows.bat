@echo off
cd /d "%~dp0"
echo Setting up Cyber Saathi backend...
echo.
if not exist venv (
    echo Creating virtual environment...
    python -m venv venv
)
call venv\Scripts\activate.bat
echo Installing requirements...
pip install -r requirements.txt
if not exist .env (
    copy .env.example .env
    echo.
    echo IMPORTANT: Opening .env in Notepad. Paste your Gemini key after GEMINI_API_KEY=
    echo Save the file and close Notepad to continue.
    notepad .env
)
echo.
echo Starting server at http://localhost:8000
echo In the app: Settings -^> Backend ^& API -^> http://<this-computer-IP>:8000
echo Press CTRL+C to stop the server.
echo.
uvicorn main:app --host 0.0.0.0 --port 8000 --reload
pause
