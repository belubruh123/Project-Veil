#!/usr/bin/env python3
"""Create a Tor v3 client-authorization keypair for the moderator onion.

Writes the public half to tor/hs/admin/authorized_clients/<name>.auth (Tor
refuses unauthorised clients before they can even fetch the descriptor) and
the private half to data/onion-auth/<name>.auth_private (0600). Paste the
private key into Tor Browser when it asks, or copy the .auth_private file into
another Tor client's ClientOnionAuthDir. Reload Tor afterwards.
    .venv/bin/python scripts/admin_onion_key.py [name]
"""
import base64, os, pathlib, sys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives import serialization as s

root = pathlib.Path(__file__).resolve().parent.parent
name = sys.argv[1] if len(sys.argv) > 1 else "operator"
onion = (root / "tor/hs/admin/hostname").read_text().strip()
k = X25519PrivateKey.generate()
b32 = lambda b: base64.b32encode(b).decode().rstrip("=")
priv = b32(k.private_bytes(s.Encoding.Raw, s.PrivateFormat.Raw, s.NoEncryption()))
pub = b32(k.public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw))
(root / "tor/hs/admin/authorized_clients").mkdir(parents=True, exist_ok=True)
(root / f"tor/hs/admin/authorized_clients/{name}.auth").write_text(f"descriptor:x25519:{pub}\n")
d = root / "data/onion-auth"; d.mkdir(parents=True, exist_ok=True); os.chmod(d, 0o700)
f = d / f"{name}.auth_private"
fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
os.write(fd, f"{onion.removesuffix('.onion')}:descriptor:x25519:{priv}\n".encode()); os.close(fd)
print(f"admin onion : http://{onion}")
print(f"private key : {f}  (paste the part after the last ':' into Tor Browser)")
print("now reload tor:  scripts/tor.sh stop && scripts/tor.sh start")
