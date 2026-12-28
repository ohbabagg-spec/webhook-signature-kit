# Webhook Signature Kit

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](#python-usage)
[![Node.js 18+](https://img.shields.io/badge/node-18%2B-339933?logo=node.js&logoColor=white)](#nodejs-usage)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-blue)](#security-guarantees)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Drop-in, **zero-dependency HMAC-SHA256 webhook signing and verification** in **Python** and **Node.js** — featuring constant-time comparison, timestamped replay protection, and secret rotation readiness.

---

## Security Guarantees

- **HMAC-SHA256 over `"{timestamp}.{raw_body}"`** (matches modern Stripe/Svix-style best practices)
- **Constant-time comparison** (`hmac.compare_digest` / `crypto.timingSafeEqual`) to prevent timing attacks
- **Replay window enforcement** (default `300s` tolerance) rejecting stale or far-future timestamps
- **Always verify the raw request bytes** — never re-serialized JSON

## Header Format

```text
X-Webhook-Signature: t=1735390000,v1=<hex_hmac_sha256>
```

## Python Usage

```python
from webhook_auth import sign_webhook, verify_webhook

header = sign_webhook(raw_body, secret="whsec_example")
is_valid = verify_webhook(raw_body, header, secret="whsec_example", tolerance_seconds=300)
```

Run built-in self-tests:
```bash
python webhook_auth.py
```

## Node.js Usage

```js
import { signWebhook, verifyWebhook } from "./webhook_auth.js";

const header = signWebhook(rawBody, "whsec_example");
const isValid = verifyWebhook(rawBody, header, "whsec_example", 300);
```

Run built-in self-tests:
```bash
node webhook_auth.js
```

## Production Checklist
- Respond `2xx` quickly and process heavy jobs asynchronously on a queue.
- Deduplicate events by `event_id` in your database (webhooks are **at-least-once**).
- Support checking both `current_secret` and `previous_secret` during key rotation.

## License

Released under the [MIT License](LICENSE).
