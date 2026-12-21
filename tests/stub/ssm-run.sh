#!/bin/sh
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# stub of infra/ssm-run.sh (SS): sh ssm-run.sh <instance-id> <script-file> [polls]  - answers like the build host would (see ssm_run.py)
exec python3 "$(dirname "$0")/ssm_run.py" "$@"
