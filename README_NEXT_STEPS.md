# PhantomNet next-step implementation

Copy these files into the matching paths in your existing repository. Keep your current `data/company/lore.txt`.

## Run

1. Ensure Ollama is running and the model exists:
   `ollama pull llama3.2:3b`
2. From the repository root, activate your virtual environment.
3. Install any missing dependencies:
   `pip install fastapi "uvicorn[standard]" pydantic`
4. Run the CLI:
   `python -m app.terminal`
5. In a second terminal, run the web app:
   `uvicorn app.main:app --reload --host 127.0.0.1 --port 8000`
6. Open `http://127.0.0.1:8000`.

## Safety and scope

This prototype never invokes a host shell. It only implements `ls`, `cd`, `pwd`, `cat`, `whoami`, `clear`, and `exit`. It is for local, synthetic lab use. Do not expose it publicly without authentication, rate limits, session isolation, and security review.

The WebSocket and REST demo currently use the same simulated command interpreter. REST requests start at `/`; WebSocket sessions retain their working directory during the connection.
