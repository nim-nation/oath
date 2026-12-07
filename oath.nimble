# Package: oath
# Authentication for Nimony: passwords, principals, refresh rotation and
# access tokens. Knows sigil and aegis; never HTTP, cookies, sessions or SQL.
version       = "0.2.0"
author        = "oath"
description   = "Password auth, opaque refresh rotation, access tokens and an OAuth2 protocol core for Nimony"
license       = "MIT"
srcDir        = "src"

requires "nim >= 0.6.5"
requires "jot >= 0.1.0"
requires "sigil >= 0.1.0"
requires "aegis >= 0.1.0"