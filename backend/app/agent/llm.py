"""Ollama client (stdlib only, no extra dependency)."""
import json
import os
import urllib.request

OLLAMA_URL = os.getenv("OLLAMA_URL", "http://localhost:11434")
MODEL = os.getenv("SENTINEL_MODEL", "llama3.2:3b")


class OllamaClient:
    def __init__(self, model: str = MODEL, url: str = OLLAMA_URL, timeout: int = 180, retries: int = 1):
        self.name, self.url, self.timeout, self.retries = model, url, timeout, retries

    def available(self) -> bool:
        try:
            urllib.request.urlopen(f"{self.url}/api/tags", timeout=3)
            return True
        except Exception:
            return False

    def generate(self, system: str, user: str, schema: dict) -> str:
        """Ask for JSON that matches `schema` (Ollama structured output). Returns the raw text."""
        body = json.dumps({
            "model": self.name, "stream": False, "format": schema,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "options": {"temperature": 0, "num_ctx": 4096},
        }).encode()
        last = None
        for _ in range(self.retries + 1):
            try:
                req = urllib.request.Request(f"{self.url}/api/chat", body, {"Content-Type": "application/json"})
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.loads(r.read())["message"]["content"]
            except Exception as exc:       # network, timeout, bad response
                last = exc
        raise RuntimeError(f"Ollama request failed: {last}")
