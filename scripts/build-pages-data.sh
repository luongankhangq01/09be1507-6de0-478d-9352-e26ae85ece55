#!/usr/bin/env bash
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$ROOT/build/tools"
javac -encoding UTF-8 -d "$ROOT/build/tools" "$ROOT/tools/PackAutoData.java"
java -cp "$ROOT/build/tools" PackAutoData --root "$ROOT" "$@"
