"""Test doubles for the external boundaries (model, database-backed stores, platform API)."""
import uuid

from conftest import make_context

from app.core.context import ContextDenied


class FakeLLM:
    def __init__(self, draft=None, error=None):
        self.draft, self.error, self.calls = draft, error, []

    def generate(self, system, prompt):
        self.calls.append((system, prompt))
        if self.error:
            raise self.error
        return self.draft


class FakeRetriever:
    def __init__(self, chunks=()):
        self.chunks, self.calls = list(chunks), []

    def retrieve(self, query, ctx, access):
        self.calls.append((query, access))
        return [c.model_copy(update={"label": f"K{i}"}) for i, c in enumerate(self.chunks, 1)]


class FakeContextClient:
    def __init__(self, ctx=None, error=None):
        self.ctx, self.error, self.calls = ctx or make_context(), error, []

    def fetch(self, incident_id, principal):
        self.calls.append(incident_id)
        if self.error:
            raise self.error
        if incident_id != self.ctx.incident_id:
            raise ContextDenied()
        return self.ctx


class MemoryConversations:
    def __init__(self):
        self.rows, self.messages = {}, {}

    def open(self, tenant_id, domain, incident_id, analyst_id):
        key = (tenant_id, domain, incident_id, analyst_id)
        for cid, k in self.rows.items():
            if k == key:
                return cid
        cid = str(uuid.uuid4())
        self.rows[cid], self.messages[cid] = key, []
        return cid

    def owns(self, conversation_id, tenant_id, domain, incident_id, analyst_id):
        return self.rows.get(conversation_id) == (tenant_id, domain, incident_id, analyst_id)

    def history(self, conversation_id, turns):
        return self.messages[conversation_id][-2 * turns:]

    def append(self, conversation_id, role, text):
        self.messages[conversation_id].append((role, text))
