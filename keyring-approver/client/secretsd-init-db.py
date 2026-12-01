# One-time bootstrap: create a secretsd database whose master key is the keyring key from the server.
# secretsd normally generates a random master key on first run and saves it via the
# key source; here the first generate_key() call returns our key and saving is skipped.
# Usage (run by `kra unlock` on first use): python3 -I secretsd-init-db.py <secretsd-src-dir> <db-path> <secretsd key source, e.g. file:/run/user/$UID/kra/key.fifo>
import base64, os, sys

src, db_path, key_source = sys.argv[1:4]
sys.path.insert(0, src)
if os.path.exists(db_path):
    sys.exit(f"{db_path} already exists; refusing to overwrite")

from secretsd import database, external_keys

os.umask(0o077)
# Fetch once (an exec: source may need a human approval), then hand it to secretsd via env
# so its own load during setup doesn't trigger a second fetch.
key_b64 = external_keys.load_ext_key(key_source)
our_key = base64.b64decode(key_b64)
assert len(our_key) == 32, "keyring key must be 32 bytes"
os.environ["KRA_BOOTSTRAP_KEY"] = key_b64
key_source = "env:KRA_BOOTSTRAP_KEY"

calls = iter([our_key])  # first call = master key; later calls (data key) stay random
real_generate = database.generate_key
database.generate_key = lambda: next(calls, None) or real_generate()
database.store_ext_key = lambda *_: None  # don't let secretsd write the key anywhere

os.makedirs(os.path.dirname(db_path), mode=0o700, exist_ok=True)
db = database.SecretsDatabase(db_path, key_source)
assert db.mk == our_key, "master key is not ours"
print(f"created {db_path} (version {db.ver}) with the keyring key as its master key")
