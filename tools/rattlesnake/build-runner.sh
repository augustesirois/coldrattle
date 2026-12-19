#!/bin/bash
# build-runner.sh RATTLE RATTLESNAKE OUTPUT: compiles rattlesnake's command-line runner (its proved VM in
# vm/src/lib.rt and the unproved runner around it in runner/src) to an x86-64 Linux executable, with
# Rattle's AnTT-only bootstrap path, reference/stage0/stage0.sh: Rattle's reference front end lowers the
# source to MIR and the bootstrap's proved backend writes the machine code. Nothing but AnTT ($ANTT),
# Bash and the GNU tools runs.
#
# This is not rattlesnake's own build (`bazel build //vm:vm //runner:runner`), which needs a full Rattle
# compiler: bootstrapping one takes 4 to 6 hours on 12 cores and 32 GiB, more than a GitHub-hosted runner
# has. stage0.sh checks no contracts, so the proofs of rattlesnake's theorem are NOT checked here.
#
# One change to rattlesnake's source, outside the proved VM: stage0.sh compiles a program only if its
# `main` returns a `u8` or an `ExitCode` (reference/stage0/src/Lib.antt, `main_id`), and the runner's
# `main` returns `()`. So a copy of runner/src is compiled in which that function is renamed `runner_main`
# and a `main() -> u8` calls it and returns 0. vm/src is compiled as it is.
#
# RATTLE is a checkout of github.com/anthropics/rattle (its rattle/ folder is used), RATTLESNAKE one of
# github.com/BastianMIllan/rattlesnake. JOBS and JOB_MEMORY are stage0.sh's; WORK keeps its steps, so a
# run that stopped goes on from there.
set -euo pipefail
rattle=$(realpath "$1")/rattle
snake=$(realpath "$2")
output=$(realpath -m "$3")

# The runner, with its `main` wrapped as described above.
runner=$(dirname "$output")/runner-src
rm -rf "$runner" && mkdir -p "$runner" && cp -R "$snake/runner/src" "$runner/src"
[ "$(grep -c '^fn main() {$' "$runner/src/main.rt")" = 1 ] || { echo 'error: expected one "fn main() {" in runner/src/main.rt' >&2; exit 1; }
sed -i 's/^fn main() {$/fn runner_main() {/' "$runner/src/main.rt"
printf '\n/// Added for Rattle'"'"'s stage 0, which needs `main` to return a byte.\n#[unconfined]\nfn main() -> u8 {\n    runner_main();\n    0\n}\n' >> "$runner/src/main.rt"
diff -u "$snake/runner/src/main.rt" "$runner/src/main.rt" || true

# One line per crate: its name, its root file and the crates it uses, as bootstrap/steps.sh writes them
# for the compiler (core, then the crate's deps in BUILD.bazel). The standard library is Rattle's own.
manifest=$rattle/rattlesnake.crates
cat > "$manifest" <<END
core library/core/src/lib.rt
os library/os/src/lib.rt core
access library/access/src/lib.rt core os
heap library/heap/src/lib.rt core access os
global library/global/src/lib.rt core
alloc library/alloc/src/lib.rt core global
std library/std/src/lib.rt core access alloc global heap os
vm $snake/vm/src/lib.rt core std
runner $runner/src/main.rt core vm std
END
# Check the library crates' deps against their BUILD.bazel files.
for crate in os access heap global alloc std; do
  want=$(sed -En 's|^ *(deps = \[)?"//library/([a-z]*)".*|\2|p' "$rattle/library/$crate/BUILD.bazel" | sort | xargs)
  have=$(grep "^$crate " "$manifest" | cut -d' ' -f3- | tr ' ' '\n' | grep -vx core | sort | xargs || true)
  [ "$want" = "$have" ] || { echo "error: $crate uses [$want] in BUILD.bazel, the manifest says [$have]" >&2; exit 1; }
done
cat "$manifest"
"$rattle/reference/stage0/stage0.sh" --unproved "$manifest" "$output"
ls -l "$output"
sha256sum "$output"
