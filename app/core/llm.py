"""Gemini on Vertex AI via the google-genai SDK: one structured generation call per question, batched embeddings."""
from __future__ import annotations

import logging

from google import genai
from google.genai import types

from app.config import Settings
from app.core.validation import Draft

log = logging.getLogger("copilot.llm")


class GeminiClient:
    def __init__(self, s: Settings):
        self.s = s
        self.client = genai.Client(vertexai=True, project=s.gcp_project, location=s.gcp_location,
                                   http_options=types.HttpOptions(timeout=int(s.llm_timeout_seconds * 1000),
                                                                 retry_options=types.HttpRetryOptions(attempts=2)))

    def generate(self, system: str, prompt: str) -> Draft:
        resp = self.client.models.generate_content(
            model=self.s.llm_model,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=system,
                temperature=self.s.llm_temperature,
                max_output_tokens=self.s.llm_max_output_tokens,
                response_mime_type="application/json",
                response_schema=Draft,
            ),
        )
        usage = resp.usage_metadata
        if usage:
            log.info('{"event": "llm_usage", "prompt_tokens": %s, "output_tokens": %s, "total_tokens": %s}',
                     usage.prompt_token_count, usage.candidates_token_count, usage.total_token_count)
        if isinstance(resp.parsed, Draft):
            return resp.parsed
        return Draft.model_validate_json(resp.text or "")

    def embed(self, texts: list[str], task_type: str) -> list[list[float]]:
        out: list[list[float]] = []
        n = self.s.embedding_batch_size
        for i in range(0, len(texts), n):
            resp = self.client.models.embed_content(
                model=self.s.embedding_model, contents=texts[i:i + n],
                config=types.EmbedContentConfig(task_type=task_type, output_dimensionality=self.s.embedding_dim))
            out.extend(e.values for e in resp.embeddings)
        return out
