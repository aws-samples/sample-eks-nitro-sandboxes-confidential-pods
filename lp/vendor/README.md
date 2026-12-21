# lp/vendor: the two files that you download by hand

The AWS script `install-pod-isolation.sh` downloads Firecracker from `github.com`. When your egress allow-list does not allow GitHub,
download the two files below by hand on **any machine with Internet access** (version = `FIRECRACKER_VERSION` of `lp/lp.env`, default
`v1.18.0`, not lower than `v1.18.0`; architecture = `ARCH`, default `x86_64`) and put them into this directory:

- `firecracker-v1.18.0-x86_64.tgz`
- `firecracker-v1.18.0-x86_64.tgz.sha256.txt`

Download page: `https://github.com/firecracker-microvm/firecracker/releases/tag/v1.18.0` (the two files are in "Assets").

The `vendor` step of `lp/10-deploy.sh` does this: it checks that `.sha256.txt` matches the archive; it pushes the archive as an OCI artifact
(tag `vendor-firecracker-<version>-<arch>`) into your ECR repository `<PREFIX>-demo` with the `aws ecr` layer upload calls; the build host
fetches it with its own role and checks the sha256 again; the AWS script installs it from the local file. The build host does not contact GitHub.

If your build host can reach GitHub, set `FIRECRACKER_SOURCE=github` in `lp.env` (an explicit choice) and you do not need the two files.

The `firecracker` and `jailer` binaries in the archive go into the node image. Your security team should check their origin once more
with its own process (for example against the checksum on the upstream release page, or build them from source). This sample only
guarantees that the bytes you put here are the bytes that the build host installs (the sha256 is carried through the ECR artifact and
the AMI tags).

`*.tgz` and `*.sha256.txt` in this directory are not part of the repository (see `.gitignore`).
