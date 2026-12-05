# Compilers from about four years back to the latest release, for the fixtures
# in tests/fixtures/compilers/. Built on the reference image, which supplies
# the linker and the pinned toolchains:
#
#   docker compose run --rm compilers

ARG BASE=vlk-canonical:ubuntu24.04-llvm23-rust1.99-go1.23

# GCC: the official images, each the latest release of its major version. Their
# compilers need glibc 2.38 at most, which Ubuntu 24.04 has.
FROM gcc:12.5.0-bookworm@sha256:59b9626e5d1b65f84a2d410ba8c5307d275e6ec8460edd4caa767f56f19641c2 AS gcc12
FROM gcc:13.5.0-bookworm@sha256:e42718639de97af97774d1ef8168eff7085ba5f2729762d2c3633147be5e50d8 AS gcc13
FROM gcc:14.4.0-trixie@sha256:8a3abadd450ecb778193862a6b1103b6a16d96651beca621a4813445da06c517 AS gcc14
FROM gcc:15.3.0-trixie@sha256:49064f07d5010f2c8d9bd6a3b320019ebd1196e6b582c1f0bf3a82f2e942e41b AS gcc15
FROM gcc:16.2.0-trixie@sha256:b560ecf8f694944afa8137ba7462a73f75bb799880535fcd7e0dfc890ba8b27a AS gcc16

FROM ${BASE}
# The fixtures are linked with Ubuntu's ld.lld 18, which comes first on PATH.
ENV PATH=/usr/lib/llvm-18/bin:${PATH}
COPY --from=gcc12 /usr/local /opt/gcc-12
COPY --from=gcc13 /usr/local /opt/gcc-13
COPY --from=gcc14 /usr/local /opt/gcc-14
COPY --from=gcc15 /usr/local /opt/gcc-15
COPY --from=gcc16 /usr/local /opt/gcc-16

# clang 15 to 19 from Ubuntu, 20 to 22 from apt.llvm.org; 18 and 23 are in the
# reference image.
RUN for major in 20 21 22; do \
      echo "deb [signed-by=/usr/share/keyrings/llvm.gpg] http://apt.llvm.org/noble/ llvm-toolchain-noble-$major main" \
        > "/etc/apt/sources.list.d/llvm-$major.list"; \
    done \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      clang-15 clang-16 clang-17 clang-19 clang-20 clang-21 clang-22 \
 && rm -rf /var/lib/apt/lists/*

# Go: the latest patch release of each minor version.
RUN for release in \
      1.19.13:4643d4c29c55f53fa0349367d7f1bb5ca554ea6ef528c146825b0f8464e2e668 \
      1.20.14:ff445e48af27f93f66bd949ae060d97991c83e11289009d311f25426258f9c44 \
      1.21.13:502fc16d5910562461e6a6631fb6377de2322aad7304bf2bcd23500ba9dab4a7 \
      1.22.12:4fa4f869b0f7fc6bb1eb2660e74657fbf04cdd290b5aef905585c86051b34d43 \
      1.23.12:d3847fef834e9db11bf64e3fb34db9c04db14e068eeb064f49af747010454f90 \
      1.24.13:1fc94b57134d51669c72173ad5d49fd62afb0f1db9bf3f798fd98ee423f8d730 \
      1.25.14:a21ae5633a269bcd7e90cf767e48225633795e99d831742cbf3397064fee7712 \
      1.26.11:9849f4e04ee35303714e34fbc3ac8ab44ea3e448a95aa182f91e3b9b79c710ec \
      1.27.4:7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840; do \
      version=${release%%:*}; \
      curl -fsSLo /tmp/go.tar.gz "https://go.dev/dl/go${version}.linux-amd64.tar.gz" \
      && printf '%s  /tmp/go.tar.gz\n' "${release#*:}" | sha256sum -c - \
      && mkdir -p "/opt/go-${version%.*}" \
      && tar -C "/opt/go-${version%.*}" --strip-components=1 -xzf /tmp/go.tar.gz \
      && rm /tmp/go.tar.gz || exit 1; \
    done

# Rust: the release of each December, and the latest.
RUN for version in 1.66.1 1.75.0 1.83.0 1.92.0 1.100.1; do \
      rustup toolchain install "$version" --profile minimal || exit 1; \
    done
