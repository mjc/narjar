#!/usr/bin/env bash
set -Eeuo pipefail

repository_root=$(git rev-parse --show-toplevel)
configured_path=$(git -C "$repository_root" config --local --get core.hooksPath || true)

if [[ -n $configured_path && $configured_path != .githooks ]]; then
  printf 'Refusing to replace existing core.hooksPath: %s\n' "$configured_path" >&2
  exit 1
fi

git -C "$repository_root" config --local core.hooksPath .githooks
printf 'Enabled repository hooks from %s/.githooks\n' "$repository_root"
