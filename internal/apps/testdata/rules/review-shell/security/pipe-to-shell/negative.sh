#!/usr/bin/env bash
set -euo pipefail

curl -fsSL -o /tmp/install.sh https://example.test/install.sh
sh /tmp/install.sh
