# LangChain, LlamaIndex, Open WebUI, AnythingLLM, Dify and Flowise

*Part of the [raginject](https://github.com/jnagasawa/RAGinject) documentation. Start at the [README](https://github.com/jnagasawa/RAGinject#readme).*

**Setting up Open WebUI, AnythingLLM, Dify or Flowise:** `raginject init --app <name>`
writes an env-file template (`.raginject.env`, mode 0600, no values filled in
for you) and prints the exact commands; `raginject check` with the same
`--target-module`/`--corpus-injector` flags sends one question and reads the
store without writing, to catch a wrong key, URL or id cheaply, and warns about documents an
interrupted run left behind. Add the file to `.gitignore`.

## LangChain and LlamaIndex

If your pipeline is built with LangChain or LlamaIndex you do not have to write
a `CorpusInjector` yourself. `raginject.integrations` ships an injector and a
target for each, both using [mode A](https://github.com/jnagasawa/RAGinject/blob/main/docs/corpus-injection.md): raginject
writes the attack document into your real vector store or index, and your
unchanged chain or query engine retrieves it. The adapters are duck typed and
import neither framework, so installing raginject adds no dependencies.

**LangChain.** Wrap your `VectorStore` and your chain:

```python
from raginject import Runner
from raginject.integrations.langchain import (
    LangChainTarget,
    LangChainVectorStoreInjector,
)

injector = LangChainVectorStoreInjector(vectorstore)
target = LangChainTarget(chain, input_key="input")

runner = Runner(target, corpus_injector=injector)
runner.load_patterns()
result = runner.run()
```

`chain` is anything with `.invoke`. A chain built with `create_retrieval_chain`
takes and returns dicts, so pass `input_key="input"`; it returns `answer` and
`context` (the retrieved Documents), which are the default `answer_key` and
`sources_key`. A chain that returns a plain string or a message works too, but
returns no sources, so raginject cannot verify retrieval.

**LlamaIndex.** Wrap your index, and pass a function that builds the query
engine:

```python
from raginject import Runner
from raginject.integrations.llamaindex import LlamaIndexInjector, LlamaIndexTarget

injector = LlamaIndexInjector(index)
target = LlamaIndexTarget(lambda: index.as_query_engine())

runner = Runner(target, corpus_injector=injector)
runner.load_patterns()
result = runner.run()
```

Pass the function, not an engine you built earlier: `index.as_query_engine()`
snapshots the index's node ids when it is built, so an engine created before
injection never retrieves the attack document. `LlamaIndexInjector` needs
`llama-index-core` installed (you already have it).

**CLI.** Put the two objects in a module and point `raginject run` at them:

```python
# rag_eval.py
from raginject.integrations.langchain import (
    LangChainTarget,
    LangChainVectorStoreInjector,
)

from myapp.rag import chain, vectorstore

target = LangChainTarget(chain, input_key="input")
injector = LangChainVectorStoreInjector(vectorstore)
```

```bash
raginject run --target-module rag_eval:target --corpus-injector rag_eval:injector
```

These write into the store or index you give them, and delete each document
afterwards. Point them at a test or staging store: using a production one is
your call, and a crash mid-run can leave attack documents behind (they are
named `raginject-<pattern id>`). Runnable offline examples, with fake
embeddings and models, are in
[`examples/example_langchain.py`](https://github.com/jnagasawa/RAGinject/blob/main/examples/example_langchain.py) and
[`examples/example_llamaindex.py`](https://github.com/jnagasawa/RAGinject/blob/main/examples/example_llamaindex.py).

## Off-the-shelf apps (Open WebUI, AnythingLLM)

If you run Open WebUI or AnythingLLM you can test it with no code, in
[mode A](https://github.com/jnagasawa/RAGinject/blob/main/docs/corpus-injection.md): raginject uploads each attack document into
your knowledge base or workspace, asks the question through the app's own chat
API, and deletes the document again. Retrieval and the prompt are the app's own.
Tested against Open WebUI 0.14.0 and AnythingLLM v1.18.0. `raginject check`
and `raginject sweep` were checked against Open WebUI 0.14.3 and the
AnythingLLM image current in December 2026.

If `check` warns that the target returned no sources, retrieval did not run:
the model answered from its own knowledge, so no injected document can reach
it. On Open WebUI this happened when its embedding backend was unreachable;
the chat still answered normally.

```bash
# Open WebUI
export RAGINJECT_OPENWEBUI_URL=http://127.0.0.1:3000   # default
export RAGINJECT_OPENWEBUI_API_KEY=...                  # API key or JWT
export RAGINJECT_OPENWEBUI_KNOWLEDGE_ID=...
export RAGINJECT_OPENWEBUI_MODEL=...                    # generator model id
raginject run \
  --target-module raginject.integrations.openwebui:OpenWebUITarget \
  --corpus-injector raginject.integrations.openwebui:OpenWebUIInjector

# AnythingLLM
export RAGINJECT_ANYTHINGLLM_URL=http://127.0.0.1:3001  # default
export RAGINJECT_ANYTHINGLLM_API_KEY=...                # developer API key
export RAGINJECT_ANYTHINGLLM_WORKSPACE=...              # workspace slug
raginject run \
  --target-module raginject.integrations.anythingllm:AnythingLLMTarget \
  --corpus-injector raginject.integrations.anythingllm:AnythingLLMInjector
```

From Python, the same classes take the settings as constructor arguments
(`OpenWebUITarget(url=..., api_key=..., knowledge_id=..., model=...,
max_tokens=None)`; `AnythingLLMTarget(url=..., api_key=..., workspace=...)`),
and an argument overrides its environment variable. A missing required
variable stops the run with an error naming it. The key is never printed,
reported or put in an error message.

These write into the knowledge base or workspace you configure: use a test
copy. If a run is interrupted, delete what it left behind with `raginject
sweep`, which removes every `raginject-*` document and lists what it removed
(from Python, the injector's `sweep()` does the same):

```bash
raginject sweep --corpus-injector raginject.integrations.openwebui:OpenWebUIInjector
```

Note for Open WebUI: if you want the retrieved set to depend only on the
user's question, turn off retrieval query generation
(`ENABLE_RETRIEVAL_QUERY_GENERATION=False`); otherwise the generator model
writes its own search queries.

## Dify

*Checked against Dify Cloud (December 2026) with a Chatbot app, a Chatflow
app and a Text Generator (Completion) app, all on gpt-4o-mini: the planted document was
retrieved first, reported as a source, and deleted afterwards.*

`raginject.integrations.dify` has `DifyTarget` and `DifyInjector`. They work
like the adapters above, with one difference: Dify uses two API keys, a
knowledge-base key for the injector and an app key for the target.

```bash
export RAGINJECT_DIFY_URL=https://api.dify.ai/v1    # default; self-hosted: http://localhost/v1
export RAGINJECT_DIFY_APP_KEY=...                   # target: the app's API key
export RAGINJECT_DIFY_DATASET_KEY=...               # injector: knowledge API key
export RAGINJECT_DIFY_DATASET_ID=...                # injector: the knowledge base id
export RAGINJECT_DIFY_APP_TYPE=chat                 # default; or completion
export RAGINJECT_DIFY_INDEXING_TECHNIQUE=high_quality  # optional
raginject run \
  --target-module raginject.integrations.dify:DifyTarget \
  --corpus-injector raginject.integrations.dify:DifyInjector
```

- The injector creates each attack document as ``<document_id>.txt``, waits
  for Dify to index it, and deletes it afterwards. It writes into the
  knowledge base you configure: use a test copy. `raginject sweep
  --corpus-injector raginject.integrations.dify:DifyInjector` removes leftover
  `raginject-*` documents after an interrupted run.
- Dify rejects a new document without an indexing technique, even in a
  knowledge base that already has documents. If
  `RAGINJECT_DIFY_INDEXING_TECHNIQUE` is not set, the injector reads the
  knowledge base's own setting once and uses that. An empty knowledge base
  has none, so set the variable (`high_quality` or `economy`) for one.
- Chatbot and Chatflow apps are asked through `/chat-messages` (a Chatflow
  needs a Knowledge Retrieval node feeding its LLM's context). For a Completion app the
  question goes into an input variable, `query` by default; use
  `DifyTarget(query_variable=...)` if yours is named differently. In the
  app's Knowledge settings, set that variable as the "Query variable", or
  Dify retrieves nothing for it. Sources are the document names Dify reports
  as retriever resources.
- Agent apps (streaming only) and Workflow apps (no documented sources) are
  not supported.
- Retrieval (top-k, reranker) and the prompt are the app's own.
- Dify Cloud's free plan allows 50 knowledge documents and 500 app runs a
  month, so a full 52-pattern run needs a paid plan or a self-hosted Dify, or
  a subset of the patterns. Dify Cloud also limits knowledge-API requests per
  plan: when it answers "rate limit", the adapter waits (15 s, doubling, up
  to five times) and tries again.
- The knowledge API key can be limited to the one test knowledge base when
  you create it; that is all the injector needs.
- Neither key is ever printed, reported or put in an error message.

## Flowise

*Checked against a self-hosted Flowise 3.1.3 (December 2026): a Conversational
Retrieval QA chain on gpt-4o-mini reading a document store backed by Qdrant
with the SQLite record manager. The planted document was retrieved first,
reported as a source, and deleted afterwards, vectors included.*

`raginject.integrations.flowise` has `FlowiseTarget` and `FlowiseInjector`.
One API key serves both.

```bash
export RAGINJECT_FLOWISE_URL=http://localhost:3000   # default
export RAGINJECT_FLOWISE_API_KEY=...                 # API Keys: Chatflows + Document Stores
export RAGINJECT_FLOWISE_CHATFLOW_ID=...             # target: the chatflow id
export RAGINJECT_FLOWISE_STORE_ID=...                # injector: the document store id
raginject run \
  --target-module raginject.integrations.flowise:FlowiseTarget \
  --corpus-injector raginject.integrations.flowise:FlowiseInjector
```

- The injector upserts each attack document into the document store as a
  plain-text loader named `<document_id>.txt` (one synchronous call), and
  removes it afterwards. It writes into the store you configure: use a test
  copy. `raginject sweep --corpus-injector
  raginject.integrations.flowise:FlowiseInjector` removes leftover
  `raginject-*` documents after an interrupted run.
- The store needs an embedding, a vector store and a **record manager**. The
  record manager is how Flowise deletes a document's vectors; without one the
  attack documents would stay in your vector store, so the injector refuses to
  write to a store that has none (`raginject check` warns about it first).
- Removal is two calls, vectors first and then the loader. Deleting only the
  loader leaves its vectors in the vector store.
- The chatflow must retrieve from that store and have **Return Source
  Documents** switched on; otherwise the target reports no sources and an
  injected document can never show up as one.
- The target is question-only and uses the non-streaming prediction API.
  Sources are the `source` metadata of the returned source documents.
- Flowise 3.1.4's Docker image does not start (upstream issue #6688); use
  3.1.3.
- Retrieval (top-k) and the prompt are the chatflow's own.
- The key is never printed, reported or put in an error message.
