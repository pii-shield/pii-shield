#!/bin/bash
# Time the CLI of one or more git refs on the public Loghub samples, with one
# worker and with several (PII_WORKERS). The runs of the refs are interleaved
# and the fastest of each counts, since a shared machine only ever adds time.
# Fails when the output of a ref depends on the number of workers.
#
#   scripts/cli-speed.sh origin/main HEAD
#   ROUNDS=9 WORKERS="1 4" scripts/cli-speed.sh HEAD
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"
ROUNDS="${ROUNDS:-5}"
WORKERS="${WORKERS:-1 2 4}"
COPIES="${COPIES:-20}"
[ $# -gt 0 ] || set -- HEAD

work="$(mktemp -d)"
cleanup() {
    for d in "${work}"/src-*; do
        git worktree remove --force "$d" >/dev/null 2>&1 || true
    done
    rm -rf "${work}"
}
trap cleanup EXIT

go run benchmark/loghub.go -dir "${work}/logs" >/dev/null
for _ in $(seq 1 "${COPIES}"); do cat "${work}"/logs/*.log; done > "${work}/input.log"

i=0
for ref in "$@"; do
    git worktree add --detach --quiet "${work}/src-$i" "${ref}"
    (cd "${work}/src-$i" && go build -o "${work}/cli-$i" ./cmd/cleaner)
    i=$((i + 1))
done

export PII_SALT=cli-speed-benchmark-salt-0123456789
python3 - "${work}" "${ROUNDS}" "${WORKERS}" "$@" <<'PY'
import hashlib, os, subprocess, sys, time

work, rounds, workers, refs = sys.argv[1], int(sys.argv[2]), sys.argv[3].split(), sys.argv[4:]
size = os.path.getsize(work + "/input.log") / (1 << 20)
best, digests = {}, {}
for _ in range(rounds):
    for w in workers:
        for i, ref in enumerate(refs):
            with open(work + "/input.log", "rb") as src, open(work + "/out", "wb") as out:
                start = time.perf_counter()
                subprocess.run([f"{work}/cli-{i}"], stdin=src, stdout=out, stderr=subprocess.DEVNULL,
                               env={**os.environ, "PII_WORKERS": w}, check=True)
                took = time.perf_counter() - start
            best[ref, w] = min(took, best.get((ref, w), took))
            with open(work + "/out", "rb") as f:
                digests.setdefault(ref, set()).add(hashlib.sha256(f.read()).hexdigest())

lines = [f"CLI on {size:.0f} MiB of public logs, MiB/s, best of {rounds}, {os.cpu_count()} CPUs", "",
         "| ref | " + " | ".join(f"{w} worker{'s' if w != '1' else ''}" for w in workers) + " |",
         "| --- |" + " ---: |" * len(workers)]
for ref in refs:
    lines.append(f"| {ref} | " + " | ".join(f"{size / best[ref, w]:.1f}" for w in workers) + " |")
print("\n".join(lines))
if os.environ.get("GITHUB_STEP_SUMMARY"):
    with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as f:
        f.write("\n".join(lines) + "\n")
unstable = [ref for ref, d in digests.items() if len(d) > 1]
if unstable:
    sys.exit("the output depends on the number of workers: " + ", ".join(unstable))
PY
