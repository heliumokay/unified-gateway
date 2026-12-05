# Security

Unified Gateway is intended for a trusted operator and trusted clients. Start with the loopback configuration. For remote clients, put an authenticated TLS reverse proxy in front of the Inbound service and restrict which clients can reach it. Keep Primary, the model servers, internal control endpoints, administrative routes and Unix sockets on a private network or host. The context-signing key authenticates service-to-service messages. It does not authenticate people using the public API.

A client with access to the gateway can submit model work. A client that accepts a published tool call controls its execution and permissions. Inspect potentially destructive actions on the client. Treat tool output as untrusted input.

## Handling data

The generation backend receives model input. Context processing can send selected source content to the Inbound model, and semantic review can send the candidate and supporting evidence to the Outbound model. Treat all three endpoints as trusted recipients.

The durable ledger and spool support reconnection and recovery. When a transaction aborts or its delivery is unsettled, Primary can also store the raw request and available response in an encrypted incident record under `abnormal/`. Its per-record keys are under `abnormal-keys/` in the same state directory. This happens independently of optional raw capture. The default expiry is 24 hours (`GATEWAY_ABNORMAL_TTL_SECONDS`). A backup of the complete state directory can contain both the ciphertext and keys.

If you enable the raw archive, it can store encrypted copies of request and response bodies. Restrict access to the spool, archive, keys, backups and service logs. An archive together with its decryption key can expose those bodies.

Optional completion verifiers run Python code inside the gateway process. Install only verifiers you control. Keep their files and the configuration that approves their hashes writable only by the operator.

Generate separate secrets for each installation. Keep local configuration, credentials, databases and logs outside version control. Copying a state directory or restoring it while services are writing can produce inconsistent run and delivery records.

## Reporting a vulnerability

Use **Security → Report a vulnerability** on the repository if available. Otherwise open an issue asking the maintainers for a private contact, without disclosing the vulnerability. Include the code revision and a minimal example using synthetic data. Keep production payloads, tokens and archives private.

[GitHub private vulnerability reporting](https://docs.github.com/en/code-security/how-tos/report-and-fix-vulnerabilities/report-privately)
