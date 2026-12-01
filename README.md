# my-secrets

Notes and tools for keeping secrets off a headless VPS. Notes for agents live here too.

- [keyring-approver](keyring-approver/): a phone-approved unlock for the VPS's Secret Service keyring. The key is derived by a small Vercel app and released only after an IP check, a machine signature and a human approval with a matching code. Start with [SETUP.md](keyring-approver/SETUP.md) to recreate it.

This repo is public: it holds *how* things are done, never tokens, keys, account IDs or env values.
