#!/bin/bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: MIT-0
# stub of infra/ssm-ship.sh (SHIP): bash ssm-ship.sh <instance-id> <local-file> <remote-path> - keeps a copy under $LP_WORLD.ship/
d="${LP_WORLD:?}.ship"; mkdir -p "$d"; cp "$2" "$d/$(echo "$3" | tr / _)"; echo "ssm-ship stub: $2 -> $3" >&2
