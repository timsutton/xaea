# Building with Bazel

Install Bazelisk as `bazel` and a native C toolchain (Xcode Command Line Tools
on macOS, or a C compiler and development headers on Linux). Bazelisk selects
the version from `.bazelversion`. Bazel downloads the pinned Rust toolchain
and builds the vendored liblzma with the native C toolchain.

```sh
bazel build //:xaea
bazel-bin/xaea --version
```

Use `bazel build --config=release //:xaea` for an optimized build with the
same fat link-time optimization (LTO) mode as `cargo build --release`. To build
and run in one command, use `bazel run //:xaea -- --help`.

Make dependency changes in `Cargo.toml` and update `Cargo.lock` with Cargo.
The `rules_rs` Bazel rules read those two files directly — there is no separate
Bazel lockfile to keep in sync — and use the locked versions and manifest
features. A genrule reads the package version from `Cargo.toml` for
`xaea --version`. If you change the Rust edition, update `BUILD.bazel` and the
toolchain declaration in `MODULE.bazel` to match.

`MODULE.bazel.lock` records Bazel module resolution, the pinned Rust toolchain
archives, and the checksums of downloaded crates. CI rejects a stale lockfile.
After changing dependencies or updating Bazel or its rules, run
`bazel build //:xaea` and `bazel test //:tests`, then commit any changes to this
file.

## Tests

```sh
bazel test //:tests
```

This runs the unit and CLI integration suites using the checked-in
[synthetic fixtures](../tests/fixtures/README.md). For the multi-gigabyte
Xcode fixture, use the existing Cargo fixture test with `AEA_FIXTURE` and
`--ignored`.

## Machine-local configuration

`.bazelrc` ends with `try-import %workspace%/user.bazelrc`, so a `user.bazelrc`
beside it is read on every Bazel invocation, and a checkout without one works
unchanged. `user.bazelrc` is gitignored: keep server endpoints, credentials,
and worker routing there instead of in the committed config.

## Remote cache

Point Bazel at a REAPI gRPC cache from `user.bazelrc`:

```bazelrc
build:remote_cache --remote_cache=grpc://localhost:8980
```

`bazel build --config=remote_cache //:xaea` then reads cached outputs and
uploads the results of local builds.

## Remote execution

Remote execution needs an endpoint, your scheduler's worker routing properties,
and a target platform. Use the platform `rules_rs` publishes for the triple your
workers run — it carries the libc constraint the resolved crates select on — and
the matching `llvm` toolchain so C compilation and linking happen on the
executor, which is what lets a macOS client build a Linux binary. A config in
`user.bazelrc` then looks like this, with your instance and worker properties
filled in:

```bazelrc
build:remote_exec --remote_executor=grpcs://buildbarn.example.com:443
build:remote_exec --remote_instance_name=<instance>
build:remote_exec --remote_default_exec_properties=<key>=<value>
build:remote_exec --platforms=@rules_rs//rs/platforms:x86_64-unknown-linux-gnu
build:remote_exec --extra_execution_platforms=@rules_rs//rs/platforms:x86_64-unknown-linux-gnu
build:remote_exec --extra_toolchains=@llvm//toolchain:linux_x86_64_to_linux_x86_64
build:remote_exec --symlink_prefix=bazel-linux-
```

`@rules_rs//rs/platforms` has a target per supported triple. The exec properties
must match your workers exactly, and `--remote_default_exec_properties` may be
repeated once per property. Define your own `platform` only if you need exec
properties baked into it; inherit from a `rules_rs` triple platform so the libc
constraints still line up.

```sh
bazel build --config=remote_exec //:xaea
bazel test --config=remote_exec //:tests
```

This puts the Linux binary in `bazel-linux-bin` and test logs in
`bazel-linux-testlogs`. `--remote_default_exec_properties` may be repeated once
per property.

