-- {embedding_dim} is substituted from EMBEDDING_DIM when the migration runs.
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE knowledge_sources (
    source_id        text PRIMARY KEY,
    document_name    text NOT NULL,
    source_type      text NOT NULL,
    collection       text NOT NULL,
    domains          text[] NOT NULL,
    version          text NOT NULL,
    content_hash     text NOT NULL,
    access_scope     text NOT NULL,
    approval_status  text NOT NULL,
    tenant_id        text,
    uri              text,
    ingested_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE knowledge_chunks (
    chunk_id            text PRIMARY KEY,
    source_id           text NOT NULL REFERENCES knowledge_sources(source_id) ON DELETE CASCADE,
    section_path        text NOT NULL,
    content             text NOT NULL,
    content_hash        text NOT NULL,
    incident_categories text[] NOT NULL DEFAULT '{}',
    mitre_ids           text[] NOT NULL DEFAULT '{}',
    embedding           vector({embedding_dim}),
    tsv                 tsvector GENERATED ALWAYS AS (to_tsvector('english', content)) STORED,
    ingested_at         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX knowledge_chunks_source_idx ON knowledge_chunks (source_id);
CREATE INDEX knowledge_chunks_tsv_idx ON knowledge_chunks USING gin (tsv);
CREATE INDEX knowledge_chunks_mitre_idx ON knowledge_chunks USING gin (mitre_ids);
CREATE INDEX knowledge_chunks_embedding_idx ON knowledge_chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX knowledge_sources_domains_idx ON knowledge_sources USING gin (domains);

CREATE TABLE mitre_techniques (
    technique_id text PRIMARY KEY,
    data         jsonb NOT NULL
);

CREATE TABLE conversations (
    conversation_id uuid PRIMARY KEY,
    tenant_id       text NOT NULL,
    domain          text NOT NULL,
    incident_id     text NOT NULL,
    analyst_id      text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, domain, incident_id, analyst_id)
);

CREATE TABLE conversation_messages (
    id              bigserial PRIMARY KEY,
    conversation_id uuid NOT NULL REFERENCES conversations(conversation_id) ON DELETE CASCADE,
    role            text NOT NULL,
    content         text NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX conversation_messages_conv_idx ON conversation_messages (conversation_id, id);
CREATE INDEX conversation_messages_created_idx ON conversation_messages (created_at);
