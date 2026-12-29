#!/usr/bin/env python3
"""IR preparation and verdict for scripts/verify_nikos.sh.

prepare IN.ll OUT.ll ENTRY   make npkc's IR analyzable by NIKOS
name IN.ll OUT.ll            refuse undefined values, and keep the names of the others short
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

Two more hide what npkc's own checks guarantee, so `prepare` states it:

- The sum in the result of an overflow intrinsic is unknown to NIKOS, so a
  checked `i + 1` lost its range and with it every loop index. The sum becomes
  a plain `add nsw` at the start of the block that npkc enters only without
  overflow, where that is its exact value. LLVM's verifier refuses the IR if
  anything that this block does not dominate uses the sum.
- npkc guards an index with an unsigned comparison, from which NIKOS learns
  nothing about a signed value. `i < n` unsigned means `0 <= i < n` signed
  unless n is negative as a signed number, and the block behind the guard starts
  by branching on exactly that. The path for a negative n learns nothing.

NIKOS writes the operands of every check into its database as text: a value with
a debug name by that name, any other as the whole expression it was computed
from, with shared parts repeated. That text doubles with every step of a chain
that uses a value twice (a bit buffer that is shifted by what was read from it),
and the regular expression NIKOS matches it with recurses per character, so the
analyzer crashed on the Brotli decoder with 1 GiB of stack. debugify names every
value, and `name` removes what would change the analysis:

- A debug type overrides the type NIKOS infers from the uses of a value, and
  debugify calls everything unsigned. A size of 3 bits matches no value, and then
  NIKOS infers the type as it does without debug information.
- NIKOS uses a comparison as the condition of a branch only when nothing stands
  between the two, so an `i1` gets no name.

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

CHECKED = re.compile(
    r"(?P<call>  (?P<pair>%\S+) = call \{ i\d+, i1 \} @llvm\.(?P<sign>[su])(?P<op>add|sub|mul)\.with\.overflow"
    r"\.(?P<type>i\d+)\(i\d+ (?P<a>\S+), i\d+ (?P<b>\S+)\)\n)"
    r"  (?P<value>%\S+) = extractvalue \{ i\d+, i1 \} (?P=pair), 0\n"
    r"(?P<branch>  (?P<flag>%\S+) = extractvalue \{ i\d+, i1 \} (?P=pair), 1\n"
    r"  br i1 (?P=flag), label %\S+, label %(?P<ok>\S+)\n)")

INDEX = re.compile(
    r"(?P<test>  (?P<flag>%\S+) = icmp ult i64 (?P<low>\S+), (?P<len>\S+)\n)"
    r"  br i1 (?P=flag), label %(?P<ok>idx\.ok\d*), label %(?P<trap>\S+)\n")
RANGE = re.compile(
    r"(?P<test>  (?P<x>%\S+) = icmp ule i64 (?P<low>\S+), (?P<high>\S+)\n"
    r"  (?P<y>%\S+) = icmp ule i64 (?P=high), (?P<len>\S+)\n  (?P<flag>%\S+) = and i1 (?P=x), (?P=y)\n)"
    r"  br i1 (?P=flag), label %(?P<ok>rng\.ok\d*), label %(?P<trap>\S+)\n")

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


def expose_sums(text: str) -> str:
    """Defines the value of each checked +, - and * in its no-overflow block."""
    def rewrite(match: re.Match) -> str:
        function, sums = match[0], {}

        def take(m: re.Match) -> str:
            sums[m["ok"]] = f"  {m['value']} = {m['op']} n{m['sign']}w {m['type']} {m['a']}, {m['b']}\n"
            return m["call"] + m["branch"]

        moved = CHECKED.sub(take, function)
        entries = collections.Counter(re.findall(r"label %([\w.]+)", moved))
        placed = 0

        def put(m: re.Match) -> str:
            nonlocal placed
            if m[1] not in sums:
                return m[0]
            placed += entries[m[1]] == 1
            return m[0] + sums[m[1]]

        moved = re.sub(r"^([\w.]+):.*\n", put, moved, flags=re.M)
        if placed != len(re.findall(r" = call [^\n]*\.with\.overflow\.", function)):
            die("an overflow check is not in the form nikos_gate.py knows")
        return moved

    return re.sub(r"^define .*?^}$", rewrite, text, flags=re.M | re.S)


def state_signed(text: str) -> str:
    """Puts what a passed bounds guard means for signed numbers behind it."""
    def state(m: re.Match, *facts: tuple[str, str, str]) -> str:
        ok, facts = m["ok"], [f for f in facts if "%" in f[0] + f[2]]
        if not facts:
            return m[0]
        lines = [f"  br i1 {m['flag']}, label %{ok}.len, label %{m['trap']}", f"{ok}.len:",
                 f"  %{ok}.neg = icmp slt i64 {m['len']}, 0", f"  br i1 %{ok}.neg, label %{ok}, label %{ok}.0"]
        for i, (a, relation, b) in enumerate(facts):
            after = f"{ok}.{i + 1}" if i + 1 < len(facts) else ok
            # llvm.sideeffect does nothing, but LLVM does not move it, so it cannot
            # join this branch with the one before into an `or`, from which NIKOS
            # learns nothing (it then leaves 19 more places in WP-14 unproven).
            lines += [f"{ok}.{i}:", "  call void @llvm.sideeffect()", f"  %{ok}.true{i} = icmp {relation} i64 {a}, {b}",
                      f"  br i1 %{ok}.true{i}, label %{after}, label %{m['trap']}"]
        return m["test"] + "\n".join(lines) + "\n"

    text = INDEX.sub(lambda m: state(m, ("0", "sle", m["low"]), (m["low"], "slt", m["len"])), text)
    return RANGE.sub(lambda m: state(m, ("0", "sle", m["low"]), (m["low"], "sle", m["high"]),
                                     (m["high"], "sle", m["len"])), text)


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
    out += ["\n", *unknown, f"declare void @{MARK}(i32)\n", "declare void @llvm.sideeffect()\n"]
    if heap:
        out.append(HEAP)
        if not re.search(r"^declare [^@]*@llvm\.memset\.p0\.i64\(", text, re.M):
            out.append("declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)\n")
    target.write_text(state_signed(expose_sums("".join(out))))


def name_values(source: Path, target: Path) -> None:
    text = re.sub(r"^ +#dbg_value\(i1 .*\n", "", source.read_text(), flags=re.M)
    # An insertvalue may start from poison: it fills an aggregate field by field.
    left = [line.strip() for line in text.splitlines()
            if re.match(r"  .*\b(undef|poison)\b", line) and "= insertvalue " not in line]
    if left:
        die(f"{len(left)} uses of an undefined value left, NIKOS would stop there. First: {left[0][:160]}")
    target.write_text(re.sub(r'^(!\d+ = !DIBasicType\(name: "ty\d+", size: )\d+', r"\g<1>3", text, flags=re.M))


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
    n = commands.add_parser("name")
    n.add_argument("source", type=Path)
    n.add_argument("target", type=Path)
    j = commands.add_parser("judge")
    j.add_argument("--record", action="store_true")
    j.add_argument("record_file", type=Path)
    j.add_argument("name")
    j.add_argument("entry")
    j.add_argument("results", nargs="+", metavar="DOMAIN=DB")
    args = parser.parse_args()
    if args.command == "prepare":
        prepare(args.source, args.target, args.entry)
    elif args.command == "name":
        name_values(args.source, args.target)
    else:
        judge(args)


if __name__ == "__main__":
    main()
