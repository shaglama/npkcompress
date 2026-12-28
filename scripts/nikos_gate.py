#!/usr/bin/env python3
"""IR preparation and verdict for scripts/verify_nikos.sh.

prepare IN.ll OUT.ll ENTRY   make npkc's IR analyzable by NIKOS
defined PP.ll                refuse IR in which an undefined value is still used
judge ...                    combine the domains' results and compare with the record

Three things in npkc's output stop NIKOS early, and what it cannot reach it
reports as "unreachable", which looks like a pass:

1. The slot that holds a `decreases` loop's previous measure is not written
   before the loop. LLVM turns it into `undef`, and NIKOS ends a path at the
   first operation on `undef`, so no loop body, and nothing after a loop, was
   analyzed. `prepare` gives each integer slot an unknown value instead: the
   result of an external call, which NIKOS lets be any value. Every value the
   slot can hold is covered. Each slot has its own function, so LLVM cannot
   assume that two unknown values are equal.
2. NIKOS does not know Nitpick's allocator. The definitions in HEAP state what
   runtime/npkrt.ll guarantees: never null, a trap for a bad size or when memory
   is exhausted, zeroed bytes from npk_buffer_new.
3. Nothing showed whether the analysis had reached the end of the harness.
   `prepare` puts an assertion that always holds on the harness's `pass 0i32`,
   and `judge` fails unless every domain reached it.

The record counts unproven places per function. A place is one instruction and
one kind of check, however many calling contexts reach it.
"""
import argparse
import collections
import json
import re
import sqlite3
import sys
from pathlib import Path

OK, WARNING, ERROR, UNREACHABLE = 0, 1, 2, 3  # checks.status
ASSERT = 3  # checks.kind (CheckKind::Assert)
MARK = "__ikos_assert"

HEAP = """
declare ptr @malloc(i64)
declare ptr @realloc(ptr, i64)
define internal void @nikos.check_size(i64 %n) {
  %bad = icmp ugt i64 %n, 140737488355328
  br i1 %bad, label %badreq, label %ok
badreq:
  call void @npk_trap(i32 -4104)
  unreachable
ok:
  ret void
}
define internal ptr @nikos.nonnull(ptr %p) {
  %null = icmp eq ptr %p, null
  br i1 %null, label %oom, label %ok
oom:
  call void @npk_trap(i32 -4103)
  unreachable
ok:
  ret ptr %p
}
define ptr @npk_alloc(i64 %n) {
  call void @nikos.check_size(i64 %n)
  %p = call ptr @malloc(i64 %n)
  %q = call ptr @nikos.nonnull(ptr %p)
  ret ptr %q
}
define ptr @npk_alloc_managed(i64 %n) {
  %p = call ptr @npk_alloc(i64 %n)
  ret ptr %p
}
define ptr @npk_ralloc(ptr %old, i64 %n) {
  call void @nikos.check_size(i64 %n)
  %p = call ptr @realloc(ptr %old, i64 %n)
  %q = call ptr @nikos.nonnull(ptr %p)
  ret ptr %q
}
define { { ptr, i64, i64 }, i32 } @npk_buffer_new(i64 %n) {
entry:
  %some = icmp sgt i64 %n, 0
  br i1 %some, label %make, label %empty
make:
  %p = call ptr @npk_alloc(i64 %n)
  call void @llvm.memset.p0.i64(ptr %p, i8 0, i64 %n, i1 false)
  %b0 = insertvalue { { ptr, i64, i64 }, i32 } zeroinitializer, ptr %p, 0, 0
  %b1 = insertvalue { { ptr, i64, i64 }, i32 } %b0, i64 %n, 0, 1
  %b2 = insertvalue { { ptr, i64, i64 }, i32 } %b1, i64 %n, 0, 2
  ret { { ptr, i64, i64 }, i32 } %b2
empty:
  ret { { ptr, i64, i64 }, i32 } zeroinitializer
}
"""


def die(message: str) -> None:
    sys.exit(f"[verify_nikos] FAIL: {message}")


def prepare(source: Path, target: Path, entry: str) -> None:
    modelled = set(re.findall(r"^define (?!internal)[^@]*@([\w.]+)\(", HEAP, re.M))
    text = source.read_text()
    heap = [name for name in modelled if re.search(rf"^declare [^@]*@{name}\(", text, re.M)]
    if heap and set(heap) != modelled:
        die(f"npkc declares only {sorted(heap)} of the allocator entries modelled in nikos_gate.py")
    out, unknown, marks, function = [], [], 0, ""
    for line in text.splitlines(keepends=True):
        declared = re.match(r"declare [^@]*@([\w.]+)\(", line)
        if declared and declared[1] in modelled:
            continue
        if line.startswith("define"):
            function = re.search(r'@"?([^"(]+)"?\(', line)[1]
        out.append(line)
        slot = re.match(r"  (%\S+) = alloca (i\d+)(?:, align \d+)?\s*$", line)
        if slot:
            name = f"nikos.unknown.{len(unknown)}"
            unknown.append(f"declare {slot[2]} @{name}() nounwind willreturn memory(none)\n")
            out.append(f"  %{name} = call {slot[2]} @{name}()\n  store {slot[2]} %{name}, ptr {slot[1]}\n")
        elif function == entry and re.search(r"= insertvalue \{ i32, i32 \} zeroinitializer, i32 0, 0\s*$", line):
            marks += 1
            out.append(f"  call void @{MARK}(i32 1)\n")
    if marks != 1:
        die(f"{entry} needs exactly one `pass 0i32` (its last statement), found {marks}")
    out += ["\n", *unknown, f"declare void @{MARK}(i32)\n"]
    if heap:
        out.append(HEAP)
        if not re.search(r"^declare [^@]*@llvm\.memset\.p0\.i64\(", text, re.M):
            out.append("declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\n")
    target.write_text("".join(out))


def defined(ir: Path) -> None:
    # An insertvalue may start from poison: it fills an aggregate field by field.
    left = [line.strip() for line in ir.read_text().splitlines()
            if re.match(r"  .*\b(undef|poison)\b", line) and "= insertvalue " not in line]
    if left:
        die(f"{len(left)} uses of an undefined value left, NIKOS would stop there. First: {left[0][:160]}")


def load(path: Path) -> dict:
    """{(function, kind, line, calling context): [status, ...]}

    A line is one instruction: verify_nikos.sh numbers them with debugify.
    NIKOS's own statement numbers follow the order in which a run first reports
    them, so they differ between domains.
    """
    db = sqlite3.connect(path)
    if db.execute("SELECT COUNT(*) FROM statements WHERE COALESCE(line, 0) = 0").fetchone()[0]:
        die("an instruction has no line number, so the domains' checks cannot be matched")
    parents = {i: (line, parent) for i, line, parent in db.execute(
        "SELECT x.id, s.line, x.parent_id FROM call_contexts x LEFT JOIN statements s ON s.id = x.call_id")}

    def calls(context):
        path = []
        while context in parents:
            line, context = parents[context]
            path.append(line)
        return tuple(path)

    checks = collections.defaultdict(list)
    for function, line, kind, context, status in db.execute(
        "SELECT f.name, s.line, c.kind, c.call_context_id, c.status FROM checks c"
        " JOIN statements s ON s.id = c.statement_id JOIN functions f ON f.id = s.function_id"
    ):
        if status not in (OK, WARNING, ERROR, UNREACHABLE):
            die(f"unknown NIKOS check status {status}")
        checks[function, kind, line, calls(context)].append(status)
    return checks


def reached_end(path: Path, entry: str) -> bool:
    db = sqlite3.connect(path)
    return db.execute(
        "SELECT COUNT(*) FROM checks c JOIN statements s ON s.id = c.statement_id"
        " JOIN functions f ON f.id = s.function_id WHERE f.name = ? AND c.status = ? AND c.kind = ?",
        (entry, OK, ASSERT)).fetchone()[0] > 0


def judge(args: argparse.Namespace) -> None:
    runs = dict(item.split("=", 1) for item in args.results)
    results = {domain: load(Path(path)) for domain, path in runs.items()}
    for domain, path in runs.items():
        if not reached_end(Path(path), args.entry):
            die(f"{args.name} ({domain}): the analysis never reached the harness's `pass 0i32`, so it proves nothing after the point where it stopped")
    # Every domain over-approximates the same bitcode, so what one proves holds.
    # A domain that proves a call unreachable does not enter the callee and makes
    # no checks there. A missing check counts as proven only under such a call.
    checks = set().union(*results.values())
    dead_lines = {}
    for domain, result in results.items():
        lines = collections.defaultdict(list)
        for (_, _, line, context), statuses in result.items():
            lines[line, context] += statuses
        dead_lines[domain] = {at for at, statuses in lines.items() if set(statuses) == {UNREACHABLE}}

    def proven(domain, check):
        statuses, context = results[domain].get(check), check[3]
        if statuses is not None:
            return all(s in (OK, UNREACHABLE) for s in statuses)
        return any((line, context[i + 1:]) in dead_lines[domain] for i, line in enumerate(context))

    errors, unproven, open_checks = [], collections.defaultdict(set), 0
    for check in checks:
        if any(proven(domain, check) for domain in results):
            continue
        function, kind, line = check[:3]
        if any(ERROR in result.get(check, ()) for result in results.values()):
            errors.append(function)
        open_checks += 1
        unproven[function].add((kind, line))
    if errors:
        die(f"{args.name}: {len(errors)} definite errors, in {', '.join(sorted(set(errors)))}")

    sites = {function: len(found) for function, found in sorted(unproven.items())}
    record = json.loads(args.record_file.read_text())
    if args.record:
        entry = {"domains": list(runs), "unproven": sites}
        if sites or args.name in record or len(runs) == 1:
            record[args.name] = entry
        args.record_file.write_text(json.dumps(dict(sorted(record.items())), indent=2) + "\n")
    allowed = record.get(args.name, {}).get("unproven", {})
    new = [f"{function}: {count} (recorded {allowed.get(function, 0)})"
           for function, count in sites.items() if count > allowed.get(function, 0)]
    if new:
        die(f"{args.name}: more unproven places than {args.record_file.name} records: {'; '.join(new)}")

    reached = {c[0] for c in checks if any(OK in r.get(c, ()) for r in results.values())}
    dead = sum(any(set(r.get(c, ())) == {UNREACHABLE} for r in results.values()) for c in checks)
    head = f"[verify_nikos] {args.entry} ({' + '.join(runs)}): "
    tail = f"{len(checks)} checks in {len(reached)} functions, {dead} of them unreachable, 0 errors"
    if not sites:
        print(f"{head}The program is SAFE on this entry point: {tail}, 0 unproven")
    else:
        print(f"{head}no definite error, NOT fully proven: {tail}, {open_checks} unproven at {sum(sites.values())} places in {len(sites)} functions")
    if sum(allowed.values()) > sum(sites.values()) or set(allowed) - set(sites):
        print(f"[verify_nikos] {args.name}: fewer unproven places than recorded. Update with scripts/verify_nikos.sh --record")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    p = commands.add_parser("prepare")
    p.add_argument("source", type=Path)
    p.add_argument("target", type=Path)
    p.add_argument("entry")
    d = commands.add_parser("defined")
    d.add_argument("ir", type=Path)
    j = commands.add_parser("judge")
    j.add_argument("--record", action="store_true")
    j.add_argument("record_file", type=Path)
    j.add_argument("name")
    j.add_argument("entry")
    j.add_argument("results", nargs="+", metavar="DOMAIN=DB")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.source, args.target, args.entry)
    elif args.command == "defined":
        defined(args.ir)
    else:
        judge(args)


if __name__ == "__main__":
    main()
