# Package: oath
# Authentication for Nimony: passwords, principals, refresh rotation and
# access tokens. Knows sigil and aegis; never HTTP, cookies, sessions or SQL.
version       = "0.2.0"
author        = "nim-nation"
description   = "Password auth, opaque refresh rotation, access tokens and an OAuth2 protocol core for Nimony"
license       = "MIT"
srcDir        = "src"

requires "nim >= 0.6.5"
requires "https://github.com/nim-nation/jot#v0.1.0"
requires "https://github.com/nim-nation/sigil#v0.1.0"
requires "https://github.com/nim-nation/aegis#v0.1.0"