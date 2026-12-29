#!/usr/bin/env python3
"""Controls for scripts/verify_nikos.sh: planted faults it must report, and correct twins it must accept.

Each program has the shape npkc emits for a `decreases` loop: the slot for the
previous measure is read, under a first-iteration flag, before it was written.
NIKOS stops there unless the gate prepares the IR, and everything after it then
counts as unreachable. Nitpick traps before a bad access, so the faults have to
be written in LLVM IR. The checked sum and the two guards have npkc's shape as
well, because the gate adds to the IR what they guarantee.
"""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import os
import subprocess
import tempfile

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/verify_nikos.sh"

PROGRAM = """
declare void @npk_trap(i32)
declare ptr @npk_alloc(i64)
declare ptr @npk_alloc_managed(i64)
declare ptr @npk_ralloc(ptr, i64)
declare {{ {{ ptr, i64, i64 }}, i32 }} @npk_buffer_new(i64)
declare {{ i64, i1 }} @llvm.sadd.with.overflow.i64(i64, i64)
declare i64 @any(i32)

define {{ i32, i32 }} @npk.control.nikos_proof_harness() {{
entry:
  %i = alloca i64
  %previous = alloca i64
  %seen = alloca i8
  %bytes = alloca [8 x i8]
  store [8 x i8] zeroinitializer, ptr %bytes
  %block = call ptr @npk_alloc_managed(i64 8)
  %made = call {{ {{ ptr, i64, i64 }}, i32 }} @npk_buffer_new(i64 8)
  %buffer = extractvalue {{ {{ ptr, i64, i64 }}, i32 }} %made, 0, 0
  store i64 0, ptr %i
  store i8 0, ptr %seen
  br label %head
head:
  %n = load i64, ptr %i
  %more = icmp slt i64 %n, 8
  br i1 %more, label %body, label %done
body:
  %measure = sub i64 8, %n
  %was = load i8, ptr %seen
  %first = icmp eq i8 %was, 0
  %last = load i64, ptr %previous
  %less = icmp slt i64 %measure, %last
  %good = or i1 %first, %less
  br i1 %good, label %keep, label %bad
bad:
  call void @npk_trap(i32 -4119)
  unreachable
keep:
  store i64 %measure, ptr %previous
  store i8 1, ptr %seen
  {inside}
  {step}
  store i64 %next, ptr %i
  br label %head
done:
  {after}
  %r0 = insertvalue {{ i32, i32 }} zeroinitializer, i32 0, 0
  %r1 = insertvalue {{ i32, i32 }} %r0, i32 0, 1
  ret {{ i32, i32 }} %r1
}}
"""


def store(base: str, offset: str, name: str) -> str:
    return f"%{name} = getelementptr i8, ptr %{base}, i64 {offset}\n  store i8 1, ptr %{name}"


def guarded(test: str, offset: str, kind: str = "idx") -> str:
    """A store at `offset` that npkc's guard lets through when `test` sets %ok."""
    return f"""%a = call i64 @any(i32 0)
  %b = call i64 @any(i32 1)
  {test}
  br i1 %ok, label %{kind}.ok7, label %{kind}.oob8
{kind}.oob8:
  call void @npk_trap(i32 -4099)
  unreachable
{kind}.ok7:
  {store("bytes", offset, "g")}"""


def ranged(length: int) -> str:
    return f"%x = icmp ule i64 %a, %b\n  %y = icmp ule i64 %b, {length}\n  %ok = and i1 %x, %y"


STEP = "%next = add i64 %n, 1"
CHECKED = """%sum = call { i64, i1 } @llvm.sadd.with.overflow.i64(i64 %n, i64 1)
  %next = extractvalue { i64, i1 } %sum, 0
  %over = extractvalue { i64, i1 } %sum, 1
  br i1 %over, label %ovf.trap2, label %ovf.ok3
ovf.trap2:
  call void @npk_trap(i32 -4110)
  unreachable
ovf.ok3:"""
# The length is at most 8 but can be negative, and then an index of any size passes the guard.
SIGNED_LENGTH = """%short = icmp sle i64 %b, 8
  br i1 %short, label %fine, label %long
long:
  call void @npk_trap(i32 -1)
  unreachable
fine:
  %ok = icmp ult i64 %a, %b"""

# A table entry at an index that has 2^20 terms when it is written out in full.
CHAIN = "%v0 = call i64 @any(i32 0)\n  " + "".join(
    f"%s{i} = lshr i64 %v{i}, 1\n  %v{i + 1} = xor i64 %v{i}, %s{i}\n  " for i in range(20)) + """%low = and i64 %v20, 7
  %at = getelementptr i8, ptr %bytes, i64 %low
  %entry8 = load i8, ptr %at
  %entry64 = zext i8 %entry8 to i64
  """

SAFE, ERROR, UNPROVEN, NO_END = "The program is SAFE", "definite errors, in npk.control", "more unproven places", "never reached"
IN_LOOP = store("bytes", "%n", "p")
CONTROLS = {
    # name: (code in the loop, code after the loop, loop step, expected verdict)
    "correct": (IN_LOOP, store("block", "7", "q") + "\n  " + store("buffer", "7", "r"), STEP, SAFE),
    "after_loop": (IN_LOOP, store("bytes", "8", "q"), STEP, ERROR),
    # In a buffer: sroa deletes a store past the end of a stack array that nothing reads.
    "in_loop": (store("buffer", "8", "p"), "", STEP, ERROR),
    "one_too_many": ("%m = add i64 %n, 1\n  " + store("bytes", "%m", "p"), "", STEP, UNPROVEN),
    "heap": (IN_LOOP, store("block", "8", "q"), STEP, ERROR),
    "buffer": (IN_LOOP, store("buffer", "8", "q"), STEP, ERROR),
    "endless": (IN_LOOP, "", "%next = add i64 %n, 0", NO_END),
    "checked_sum": (IN_LOOP, "", CHECKED, SAFE),
    "checked_sum_fault": (IN_LOOP, "%e = load i64, ptr %i\n  " + store("buffer", "%e", "q"), CHECKED, ERROR),
    "sum_after_overflow": (IN_LOOP, "", CHECKED.replace("i32 -4110)", "i32 -4110)\n  store i64 %next, ptr %i"), "does not dominate"),
    "sum_other_entry": (IN_LOOP, "", CHECKED.replace("  unreachable", "  br label %ovf.ok3"), "not in the form"),
    "sum_flag_unused": (IN_LOOP, "", CHECKED.replace("i1 %over", "i1 %more"), "not in the form"),
    "index": (IN_LOOP, guarded("%ok = icmp ult i64 %a, 8", "%a"), STEP, SAFE),
    "index_fault": (IN_LOOP, guarded("%ok = icmp ult i64 %a, 9", "%a"), STEP, UNPROVEN),
    "index_negative_length": (IN_LOOP, guarded("%ok = icmp ult i64 %a, -1", "%a"), STEP, UNPROVEN),
    "index_signed_length": (IN_LOOP, guarded(SIGNED_LENGTH, "%a"), STEP, UNPROVEN),
    "long_expression": (IN_LOOP, CHAIN + "%in = and i64 %entry64, 7\n  " + store("buffer", "%in", "q"), STEP, SAFE),
    "long_expression_fault": (IN_LOOP, CHAIN + "%past = and i64 %entry64, 15\n  " + store("buffer", "%past", "q"), STEP, UNPROVEN),
    "range_low": (IN_LOOP, guarded(ranged(7), "%a", "rng"), STEP, SAFE),
    "range_high": (IN_LOOP, guarded(ranged(7), "%b", "rng"), STEP, SAFE),
    "range_fault": (IN_LOOP, guarded(ranged(8), "%a", "rng"), STEP, UNPROVEN),
    "range_negative_length": (IN_LOOP, guarded(ranged(-1), "%a", "rng"), STEP, UNPROVEN),
}


def run(work: Path, name: str, ir: str, record: str = "{}") -> subprocess.CompletedProcess:
    folder = work / name
    folder.mkdir()
    (folder / "control.ll").write_text(ir)
    (folder / "record.json").write_text(record)
    return subprocess.run([SCRIPT, folder / "control.ll"], text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          env={**os.environ, "NIKOS_RECORD": str(folder / "record.json")})


def main() -> None:
    programs = {name: PROGRAM.format(inside=c[0], after=c[1], step=c[2]) for name, c in CONTROLS.items()}
    one = '{"control": {"domains": ["interval"], "unproven": {"npk.control.nikos_proof_harness": %d}}}'
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(4) as pool:
        work = Path(tmp)
        runs = {name: pool.submit(run, work, name, ir) for name, ir in programs.items()}
        # A recorded place is accepted, but never called SAFE. A definite error is never accepted.
        runs["recorded"] = pool.submit(run, work, "recorded", programs["one_too_many"], one % 1)
        runs["recorded_error"] = pool.submit(run, work, "recorded_error", programs["after_loop"], one % 9)
        no_end = programs["correct"].replace("zeroinitializer, i32 0, 0\n", "zeroinitializer, i32 3, 0\n")
        runs["no_pass_0"] = pool.submit(run, work, "no_pass_0", no_end)
        expected = {name: c[3] for name, c in CONTROLS.items()}
        expected |= {"recorded": "NOT fully proven", "recorded_error": ERROR, "no_pass_0": "exactly one `pass 0i32`"}
        for name, want in expected.items():
            result = runs[name].result()
            passes = want in (SAFE, "NOT fully proven")
            assert (result.returncode == 0) == passes and want in result.stdout, f"{name}: expected {want!r}, got:\n{result.stdout}"
            assert want == SAFE or SAFE not in result.stdout, name
    print(f"NIKOS gate PASS: {len(expected)} controls, planted faults in and after loops, on the stack, on the heap and behind guards, are reported")


if __name__ == "__main__":
    main()
