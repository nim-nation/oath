## oath/errors — authentication failures as values.
##
## Store failures and authentication failures are separate: the adapter says
## what the database did, the auth layer says what that means to a caller.
## Prefixes avoid collisions when breeze imports helm, siphon and oath
## together (helm owns `se*`, siphon owns `de*`).

import std/result

type
  AuthErrorKind* = enum
    aeInvalidCredentials,
    aeUnknownUser,
    aeAccountDisabled,
    aeAccountLocked,
    aeEmailTaken,
    aeInvalidEmail,
    aeWeakPassword,
    aeRefreshInvalid,
    aeRefreshExpired,
    aeRefreshRevoked,
    aeRefreshReused,
    aeTokenInvalid,
    aeStoreFailed,
    aeInternal

  AuthError* = object
    kind*: AuthErrorKind
    detail*: string

  AuthStoreErrorKind* = enum
    aseNotFound, aseConflict, aseUnavailable, aseInternal

  AuthStoreError* = object
    kind*: AuthStoreErrorKind
    detail*: string

proc authError*(kind: AuthErrorKind; detail = ""): AuthError =
  AuthError(kind: kind, detail: detail)

proc authStoreError*(kind: AuthStoreErrorKind; detail = ""): AuthStoreError =
  AuthStoreError(kind: kind, detail: detail)

proc storeFailure*(e: AuthStoreError): AuthError =
  ## A store error that is not an expected "not found". Conflict is surfaced
  ## as a taken email because the user store is the only writer that can hit
  ## it in the MVP.
  case e.kind
  of aseConflict: authError(aeEmailTaken, e.detail)
  of aseNotFound: authError(aeUnknownUser, e.detail)
  of aseUnavailable, aseInternal: authError(aeStoreFailed, e.detail)