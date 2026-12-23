#!/usr/bin/env bash
# Times the original gitleaks against this one, on Kubernetes 1.32.0 and on the history of gitleaks.
# Prints medians. Needs hyperfine 2, Python 3, git and gitleaks 8.30.1. Usage: bench/run.sh [runs]
# GITLEAKS is the original; OTHER can be the path of Betterleaks, to time that too.
set -euo pipefail
cd "$(dirname "$0")/.."
root=$PWD
original=${GITLEAKS:-$(command -v gitleaks)}
blood pkg fetch
blood build --release gitleaks_cli.main -o build/gitleaks
data=build/bench-data
mkdir -p "$data/one" build/times
if [ ! -d "$data/kubernetes" ]; then
  mkdir "$data/kubernetes"
  curl -fsSL https://github.com/kubernetes/kubernetes/archive/refs/tags/v1.32.0.tar.gz | tar -xz -C "$data/kubernetes" --strip-components 1
fi
[ -d "$data/gitleaks" ] || git clone -q --branch v8.30.1 https://github.com/gitleaks/gitleaks "$data/gitleaks"
[ -d "$data/source" ] || git -C "$data/gitleaks" worktree add -q --detach "$root/$data/source" v8.30.1
echo 'a = 1' > "$data/one/a.txt"
cd "$data"

runs=${1:-20}
compare() {
  local name=$1
  shift
  local list=(--command-name original "$original $*" --command-name blood "$root/build/gitleaks $*")
  if [ -n "${OTHER:-}" ] && [ "$1" = dir ]; then list+=(--command-name other "$OTHER $2 --no-banner --redact"); fi
  hyperfine --shell=none --ignore-failure --warmup 2 --runs "$runs" --export-json "$root/build/times/$name.json" "${list[@]}"
}
quiet="--no-banner --redact=100"
compare kubernetes dir kubernetes $quiet
compare source dir source $quiet
compare one-file dir one $quiet
compare history git gitleaks $quiet

cd "$root"
python3 - <<'PY'
import json
print("| Scan | original | Blood | | original CPU | Blood CPU |\n|---|---|---|---|---|---|")
for name in ("kubernetes", "source", "one-file", "history"):
    results = [r["summary"] for r in json.load(open(f"build/times/{name}.json"))["results"]]
    wall = [r["time_wall_clock"]["median"] * 1000 for r in results]
    cpu = [r["time_cpu"]["median"] * 1000 for r in results]
    print(f"| {name} | {wall[0]:,.1f} ms | {wall[1]:,.1f} ms | {wall[0] / wall[1]:.0f}x | {cpu[0]:,.0f} ms | {cpu[1]:,.0f} ms |" + (f" other: {wall[2]:,.1f} ms" if len(wall) > 2 else ""))
PY
