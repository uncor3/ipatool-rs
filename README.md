Download IPAs directly from Apple, a port of ipatool by @majd to pure Rust

```shell
Usage: ipatool-rs <COMMAND>

Commands:
  auth
  search
  purchase
  download
  list-versions
  get-version-metadata
  help                  Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help (see more with '--help')
  -V, --version  Print version

```

It will default to cli feature so use it like this if you want to use it as a library:

```toml
[dependencies]
ipatool = { version = "0.3.0", default-features = false }
```

### Fresh-device authentication testing

The opt-in Cargo feature `test-machine-identity` generates a random locally
administered unicast MAC whenever an `IpaTool` is created, deriving the matching
GUID from the same six bytes. That identity stays fixed for login, provisioning,
2FA retries and subsequent requests through that instance.

```sh
cargo run --features test-machine-identity -- auth login --help
```

With the feature enabled, account credentials, anisette provisioning and kbsync
live only in memory; cookies start empty and are not saved. A new `IpaTool` starts
fresh without reading or overwriting the normal account/keychain/cookie state.
Verified public Apple binaries still use the shared cache. CLI login state is lost
when its process exits; use an in-process library/app flow for subsequent actions.
Apple decides whether a new identity requires 2FA; the feature does not force it.

In iDescriptor, enable its forwarding feature explicitly:

```sh
cargo run --features test-machine-identity
```

The feature is disabled by default. Normal builds use the stable real hardware
identity and Go-compatible persistent account backends.

Not affiliated with Apple
