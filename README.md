# CodeYield Connector

An experimental single-user desktop CLI for ChatGPT plan usage. No CodeYield account, remote gateway or API key. Requires Python 3.11+ on Linux or macOS and a browser on the same machine. OpenAI eligibility and plan limits apply. Live sign-in has not yet been verified.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v
python connector.py login
python connector.py models
python connector.py ask MODEL_ID
python connector.py logout
```

Replace MODEL_ID with an available model. Enter one line when prompted. The prompt goes directly to OpenAI and may consume plan usage or available credits. [Manage usage](https://chatgpt.com/settings/usage). The CLI prints reported input/output counts to stderr. No automatic paid fallback. Usage sharing is off by default.

Credentials are stored unencrypted in ~/.codeyield-connector/session.json with owner-only permissions. Keep this folder private and out of shared backups. Sign out to revoke the refresh token and clear tokens. If revocation fails the record remains for retry. Review access in ChatGPT settings. One registration per installation. This preview has no account switching, hosted routing, agent execution or shared subscription support.

[OpenAI integration guide](https://developers.openai.com/siwc/token-sharing-open-source)

## Optional CodeYield usage reports

If your workspace offers ChatGPT plan reporting, create a dedicated reporting key in API keys. Choose the project there. After login run `python connector.py pair`, enter the key at the hidden prompt and verify the workspace and project IDs. The key is stored alongside your local credentials. A new login or successful logout clears pairing.

Use `python connector.py ask MODEL_ID --sync` for one shared request. Plain ask never contacts CodeYield. The connector checks the binding before prompting and posts only a random report ID, broad model family, and input/output totals on completion to https://api.codeyieldai.com/v1/connect/events. CodeYield sees normal connection metadata and records receipt time. Workspace activity may be visible to members. No prompt, response, exact model, ChatGPT identity or OAuth tokens are shared with CodeYield.

Each accepted report counts as one CodeYield workspace request. Reporting cannot enforce a limit on independent ChatGPT usage. A failed report never retries the prompt. Run `python connector.py unpair` to remove local pairing and revoke the key in API keys to disable it everywhere. Existing reports remain.
