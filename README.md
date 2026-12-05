# Unified Gateway

Unified Gateway gives agent clients one OpenAI-style endpoint for self-hosted models. You choose the models for context processing, generation and review. The gateway can check a proposed tool call before streaming it back. The client owns tool execution and sends the result back to continue the conversation.

For long-running tasks, the gateway keeps a local ledger. An exact retry can attach to the same execution step. Clients that send execution, node or branch identifiers should reuse them on reconnect (for example, `X-Cursor-Execution-ID` and `X-Cursor-Branch-ID`). Keep messages, tool definitions and generation parameters unchanged for an exact retry. A new tool result advances the task. The ledger cannot guarantee that an external tool ran exactly once.

## Run locally

Use Linux with glibc, Python 3.12, the OpenSSL CLI, and reachable llama.cpp-compatible inference backends. The dependency lock includes hashes for x86-64 and arm64 Linux wheels. The gateway does not download or start a model. Configure three role URLs. They may refer to the same server if its concurrency and context limits can serve the combined load. For the default generation path, the Primary backend must serve `/health` and `/slots` for startup, plus `/apply-template`, `/tokenize` and `/v1/chat/completions` for generation. A successful model probe does not exercise these request paths. Start on loopback and keep the control port private.

On a minimal Ubuntu 24.04 host, install the OS prerequisites first:

```sh
sudo apt-get update
sudo apt-get install git curl openssl python3.12-venv
```

1. Clone the repository, create the environment and initialize a site.

   ```sh
   git clone https://github.com/heliumokay/unified-gateway.git
   cd unified-gateway
   python3.12 -m venv .venv
   .venv/bin/python -m pip install -r requirements.txt
   .venv/bin/python -m pip check
   .venv/bin/python bin/init-site
   ```

   To try the gateway before connecting a model server, run the [local tests](#development). They start the gateway and exercise its HTTP interface using loopback model fixtures.

2. Edit `.gateway/gateway.env`. Set `INBOUND_LLM_URL`, `PRIMARY_LLM_URL` and `OUTBOUND_LLM_URL` to backend **base URLs**, without the trailing `/v1`. For a server that advertises multiple models, set the corresponding `INBOUND_MODEL_ID`, `PRIMARY_MODEL_ID` or `OUTBOUND_MODEL_ID` to its exact advertised ID. Probe the configured servers and save the result.

   ```sh
   .venv/bin/python bin/probe-endpoints.py \
     --config .gateway/gateway.env --output .gateway/endpoint-contracts.json
   ```

3. Start Primary in one terminal. In a second terminal, check its control port and start Inbound once the check succeeds.

   ```sh
   .venv/bin/python bin/launch-primary
   ```

   ```sh
   curl --fail --silent --show-error http://127.0.0.1:8081/health && .venv/bin/python bin/launch-inbound
   ```

4. Check the client-facing listener.

   ```sh
   curl --fail --silent --show-error http://127.0.0.1:8000/health
   curl --fail --silent --show-error http://127.0.0.1:8000/v1/models
   ```

Use `http://127.0.0.1:8000/v1` as the client base URL and the model ID listed by `/v1/models`. The default alias is `unified-gateway`. This smoke request performs real inference on the backends you configured.

```sh
curl --no-buffer --fail-with-body http://127.0.0.1:8000/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"model":"unified-gateway","stream":true,"messages":[{"role":"user","content":"Say hello in one sentence."}]}'
```

## How a request moves through the gateway

| Component | Responsibility |
| --- | --- |
| Inbound | Accepts client requests, handles supported Chat Completions and Responses formats, and prepares the context passed to Primary. |
| Primary | Owns the run ledger, calls the generation backend, tracks time budgets and attachments, and authorizes publication. |
| Outbound review | Checks a candidate before publication. Some decisions are deterministic. Candidates that need semantic review can use the configured review model. |
| Client | Receives the response, executes any tools it accepts, and returns their results. |

For `/v1/responses` clients that continue a conversation, resend the relevant assistant and tool items. Sending only `previous_response_id` can return HTTP 409 with `unreplayable_previous_response`.

A successful stream handshake means the connection opened. Inspect the stream for an error event as well as tool calls or final content. A soft generation timeout can close the current step with `primary_generation_soft_horizon_closed`. Clients should surface that outcome. It does not establish that the user's task finished.

## Configuration and operation

The [example site](config/gateway.env.example) lists role and listener settings. The default development site is `.gateway/`, which Git ignores. Keep production state, credentials and backups outside the checkout. Set `UNIFIED_GATEWAY_CONFIG_DIR` to use another site. The generated endpoint contract binds model discovery to this installation. After an intentional backend change, review the new advertised models and rerun the probe.

See [operations](docs/operations.md) for startup checks, diagnostics and service isolation. Read the [security policy](SECURITY.md) before exposing any listener beyond loopback.

## Development

Run the local tests with the same Python environment used to start the service. The process tests use local fixtures.

```sh
.venv/bin/python -B -m unittest discover -s tests -v
```

## License

[MIT](LICENSE).
