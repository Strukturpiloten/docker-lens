#!/usr/bin/env bash

# Compare complete releases, never a prefix such as 28.5.1 vs 28.5.10.
native_engine_release_matches() {
  local lane=$1 expected=$2 actual=$3
  case "$lane" in
    upstream-rootful|upstream-rootless) [[ $actual == "$expected" ]] ;;
    *) return 1 ;;
  esac
}
