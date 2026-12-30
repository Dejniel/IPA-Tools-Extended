# Build And Verification

## Build

Use Go 1.26.5 or newer and a native C/C++ toolchain with CGO enabled. Current
dependencies require CGO; a pure-Go cross-build is not a supported shortcut.

```sh
git clone https://github.com/Dejniel/ipa-tools-extended.git
cd ipa-tools-extended
go build -trimpath -o ipatool .
./ipatool --help
```

The executable remains `ipatool`. The Go module remains
`github.com/majd/ipatool/v2`, preserving internal imports and compatibility
with the upstream codebase. Clone and build this repository to obtain this
project; a differently named GitHub repository does not change the module path.

## Tests

Generate mocks before testing a fresh checkout:

```sh
go generate ./...
go test ./... -skip '^TestSignerIntegration$'
go test -race ./cmd ./internal/secretservice ./pkg/keychain
go vet ./...
```

`TestSignerIntegration` is an external integration check, not part of the
offline command above. Leave the environment-gated live/runtime tests disabled
unless intentionally running them with their required private setup. Ordinary
keyring integration tests use a private `dbus-daemon`, not the user's keyring.

Do not commit account credentials, cookies, tokens, private runtime state,
personalized app packages or captured authentication traffic as test fixtures.

## Verification Status

| Scope | Status |
| --- | --- |
| Linux authentication | Repeated real account login, account/status reads and saved-session reuse verified |
| App Store downloads | Free-license acquisition, normal saved-password refresh and complete IPA downloads verified; ZIP CRC checks passed |
| Selectable 2FA delivery | Number/mode selection, cancellation and retry behavior have synthetic coverage; the selectable delivery route has not been verified against a live challenge |
| Offline checks | Standard offline suite, focused race checks and `go vet` passed |
| Other host platforms | Upstream platform paths are retained, but do not have the same live verification as Linux |

Downloads still depend on Apple account entitlement, Store availability and
network connectivity. The first authentication can need runtime-asset downloads
and take longer than subsequent logins. Further authentication details are in
[Native Store authentication](../AMD_RUNTIME.md).

Return to the [project overview](../README.md).
