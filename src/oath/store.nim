## oath/store — the persistence ports.
##
## These are plain `proc` fields, like helm's SessionStore, so an adapter can
## be a set of closures over a connection. The core never imports SQL.

import std/result
import ./errors

const
  userStatusActive* = "active"
  userStatusDisabled* = "disabled"
  userStatusLocked* = "locked"

type
  UserRecord* = object
    id*: int64
    publicId*: string
    email*: string
    passwordHash*: string
    status*: string
    emailVerified*: bool
    authVersion*: int64

  UserStore* = ref object
    byEmail*: proc (email: string): Result[UserRecord, AuthStoreError] {.closure.}
    byPublicId*: proc (publicId: string):
      Result[UserRecord, AuthStoreError] {.closure.}
    create*: proc (publicId, email, passwordHash: string):
      Result[UserRecord, AuthStoreError] {.closure.}
    setPassword*: proc (publicId, passwordHash: string):
      Result[bool, AuthStoreError] {.closure.}
    updatePasswordHash*: proc (publicId, passwordHash: string):
      Result[bool, AuthStoreError] {.closure.}
    setStatus*: proc (publicId, status: string):
      Result[bool, AuthStoreError] {.closure.}
    bumpAuthVersion*: proc (publicId: string):
      Result[int64, AuthStoreError] {.closure.}

  RefreshRecord* = object
    ## `usedAt` and `revokedAt` are unix seconds with 0 meaning "never", so
    ## an adapter can map them straight to nullable columns.
    id*: int64
    familyId*: string
    userPublicId*: string
    scope*: string
    tokenHash*: string
    createdAt*: int64
    expiresAt*: int64
    usedAt*: int64
    revokedAt*: int64
    replacedBy*: string

  RefreshStore* = ref object
    create*: proc (r: RefreshRecord): Result[bool, AuthStoreError] {.closure.}
    find*: proc (tokenHash: string):
      Result[RefreshRecord, AuthStoreError] {.closure.}
    markUsed*: proc (id: int64; replacedBy: string; now: int64):
      Result[bool, AuthStoreError] {.closure.}
    revokeFamily*: proc (familyId: string; now: int64):
      Result[int, AuthStoreError] {.closure.}
    revokeAllForUser*: proc (userPublicId: string; now: int64):
      Result[int, AuthStoreError] {.closure.}
    revokeToken*: proc (tokenHash: string; now: int64):
      Result[bool, AuthStoreError] {.closure.}
    purge*: proc (nowUnix: int64): Result[int, AuthStoreError] {.closure.}