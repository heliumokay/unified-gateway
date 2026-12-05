# Operating Unified Gateway

## Bring up a site

Start inference backends first, then Primary, then Inbound. Check Primary's HTTP health endpoint before starting Inbound. A process manager can report a running process while Primary is still loading durable state. Set the service readiness window using cold starts measured on your own state volume.

The role URLs in the site file select model backends. The public listener and the Primary control listener are separate ports. Keep Primary private. Use the address of Inbound for agent clients. Check the public model alias with `GET /v1/models`.

```sh
.venv/bin/python bin/probe-endpoints.py \
  --config .gateway/gateway.env --expected .gateway/endpoint-contracts.json
```

The probe compares the advertised model IDs and discovered slot counts and context sizes with the saved contract. Inbound startup also checks Primary's health and slot count. The generation backend must return HTTP 200 from `GET /health` and a list of slots from `GET /slots`. The gateway uses `POST /apply-template` and `POST /tokenize` to budget prompts. Exercise your client with a short chat and a harmless tool call to check generation and tool compatibility.

## Diagnose an interrupted response

Look for `primary_generation_budget_exhausted` in the Primary service output and correlate the request with its control error. The diagnostic reports the progress observed at the reader when the soft budget expired.

| Progress | What the reader observed |
| --- | --- |
| `awaiting_first_fragment` | No supported non-empty generated fragment had been recognized. There may already be bytes in the unframed tail. |
| `private_reasoning` | At least one recognized reasoning fragment and no visible answer or tool progress. |
| `tool_arguments_incomplete` | An argument delta without a corresponding observed close. No tool execution is implied. |
| `unknown` | The available observations did not support a classification. Check `diagnosis_collected` to distinguish an unavailable snapshot. |

`framed_data_events` counts complete SSE data events. `parsed_json_events` counts payloads that parsed as JSON. `unframed_tail_bytes` counts bytes after the last complete frame. The event contains counts and timing rather than the text of the model response. An individual reasoning delta establishes its presence; the delta count and timestamps give more context about activity over time.

## State and deployment

Give the gateway a persistent, access-controlled state directory and stable keys. Keep the database, its WAL sidecars and the spool together. For a filesystem-level backup, stop writers or use a consistent filesystem snapshot. A blank ledger can allow a previously submitted operation to start again. Do not use an empty state directory as a way to retry an interrupted tool action.

The core developer setup runs as an unprivileged user. The [Linux systemd units](../systemd/README.md) describe a split-service installation with separate service accounts and credentials. They require provisioned accounts, directories, credentials, and a site appropriate to the host. Optional lifecycle and encrypted raw-archive services use Linux facilities and have their own storage and access requirements. Protect the archive decryption key separately from archived data.

To troubleshoot an installation, begin with the output of the endpoint probe, the two health endpoints and the relevant service error. Share synthetic examples when reporting a problem.
