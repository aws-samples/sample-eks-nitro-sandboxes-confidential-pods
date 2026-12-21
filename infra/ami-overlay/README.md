# infra/ami-overlay

Copies of the files that the AWS-published node image build uses to install the Nitro Sandboxes runtime on an Amazon EKS
AL2023 node: `install-pod-isolation.sh`, `helpers/aws-clients.sh`, `set-kernel-arg` and `pod-isolation/*`. They are copied from the
`templates/al2023/...` directories of the `awslabs/amazon-eks-ami` repository (branch `main`, at the time of the test). That
repository is released under the MIT-0 license (Copyright Amazon.com, Inc. or its affiliates; no attribution required), which
applies to these copies. They are shipped here so that the build host does not need access to GitHub. `SHA256SUMS` pins the
copies; `infra/remote/ami.sh` and `tests/lp-firecracker-selftest.sh` check it.

The only difference from the upstream files is the two-line SPDX header (copyright and `SPDX-License-Identifier: MIT-0`) that
was added at the top of each file (after the shebang line, if there is one); nothing else in these files is edited. The
sums in `SHA256SUMS` are those of the files with this header. `README.md` is not listed in `SHA256SUMS`.

The only thing this sample does around the files: with `FIRECRACKER_SOURCE=ecr` the build runs the script with a shell function
`curl` (`infra/remote/fc-curl-wrapper.sh`) that answers the two Firecracker requests from the tarball that the build host pulled
from your ECR repository; every other request goes to the real `curl`.

If a newer AWS version of these files exists, replace the copies, add the same two header lines, regenerate `SHA256SUMS`
(`cd infra/ami-overlay && find . -type f ! -name SHA256SUMS ! -name README.md | LC_ALL=C sort | xargs shasum -a 256 > SHA256SUMS`)
and run `tests/lp-firecracker-selftest.sh`.
