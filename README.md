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

Replace MODEL_ID with an available model. Enter one line when prompted. The prompt goes directly to OpenAI and may consume plan usage or available credits. [Manage usage](https://chatgpt.com/settings/usage). The CLI prints reported input/output counts to stderr. There is no automatic paid fallback or telemetry.

Credentials are stored unencrypted in ~/.codeyield-connector/session.json with owner-only permissions. Keep this folder private and out of shared backups. Sign out to revoke the refresh token and clear tokens. If revocation fails the record remains for retry. Review access in ChatGPT settings. One registration per installation. This preview has no account switching, hosted routing, agent execution or shared subscription support.

[OpenAI integration guide](https://developers.openai.com/siwc/token-sharing-open-source)
